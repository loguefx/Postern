// Package directory drives the embedded LLDAP server. LLDAP is the engine;
// Postern owns the experience (plain-language groups, recipes, invites).
//
// Users and groups go through LLDAP's GraphQL API. Passwords go through the
// LDAP Password Modify extended op, because LLDAP's GraphQL API doesn't set
// passwords (it uses OPAQUE).
package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ReadonlyGroup is LLDAP's built-in group for bind accounts that may read the whole directory.
const ReadonlyGroup = "lldap_strict_readonly"

type Client struct {
	base       string // e.g. http://lldap:17170
	user, pass string
	http       *http.Client

	mu    sync.Mutex
	token string
}

func NewClient(apiURL, adminUser, adminPass string) *Client {
	return &Client{
		base: strings.TrimRight(apiURL, "/"),
		user: adminUser,
		pass: adminPass,
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

type Group struct {
	ID          int    `json:"id"`
	DisplayName string `json:"displayName"` // this is also the LDAP cn
}

type User struct {
	ID          string  `json:"id"` // LDAP uid
	Email       string  `json:"email"`
	DisplayName string  `json:"displayName"`
	Groups      []Group `json:"groups"`
}

type NewUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName,omitempty"`
	FirstName   string `json:"firstName,omitempty"`
	LastName    string `json:"lastName,omitempty"`
}

var errUnauthorized = errors.New("lldap: unauthorized")

func (c *Client) login(ctx context.Context) error {
	body, _ := json.Marshal(map[string]string{"username": c.user, "password": c.pass})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/auth/simple/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("lldap login: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("lldap login: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("lldap login: %w", err)
	}
	c.token = out.Token
	return nil
}

// gql runs a GraphQL operation, logging in (or back in) as needed.
func (c *Client) gql(ctx context.Context, query string, vars map[string]any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == "" {
		if err := c.login(ctx); err != nil {
			return err
		}
	}
	err := c.do(ctx, query, vars, out)
	if errors.Is(err, errUnauthorized) {
		if err := c.login(ctx); err != nil {
			return err
		}
		err = c.do(ctx, query, vars, out)
	}
	return err
}

func (c *Client) do(ctx context.Context, query string, vars map[string]any, out any) error {
	body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/graphql", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("lldap graphql: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return errUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("lldap graphql: HTTP %d", resp.StatusCode)
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return fmt.Errorf("lldap graphql: %w", err)
	}
	if len(env.Errors) > 0 {
		msgs := make([]string, len(env.Errors))
		for i, e := range env.Errors {
			msgs[i] = e.Message
		}
		return fmt.Errorf("lldap graphql: %s", strings.Join(msgs, "; "))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

func (c *Client) Groups(ctx context.Context) ([]Group, error) {
	var out struct{ Groups []Group }
	err := c.gql(ctx, `query { groups { id displayName } }`, nil, &out)
	return out.Groups, err
}

func (c *Client) Users(ctx context.Context) ([]User, error) {
	var out struct{ Users []User }
	err := c.gql(ctx, `query { users { id email displayName groups { id displayName } } }`, nil, &out)
	return out.Users, err
}

func (c *Client) CreateGroup(ctx context.Context, name string) (Group, error) {
	var out struct{ CreateGroup Group }
	err := c.gql(ctx, `mutation($name: String!) { createGroup(name: $name) { id displayName } }`,
		map[string]any{"name": name}, &out)
	return out.CreateGroup, err
}

func (c *Client) CreateUser(ctx context.Context, u NewUser) error {
	return c.gql(ctx, `mutation($user: CreateUserInput!) { createUser(user: $user) { id } }`,
		map[string]any{"user": u}, nil)
}

func (c *Client) DeleteUser(ctx context.Context, id string) error {
	return c.gql(ctx, `mutation($id: String!) { deleteUser(userId: $id) { ok } }`,
		map[string]any{"id": id}, nil)
}

func (c *Client) AddUserToGroup(ctx context.Context, userID string, groupID int) error {
	return c.gql(ctx, `mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }`,
		map[string]any{"u": userID, "g": groupID}, nil)
}

func (c *Client) RemoveUserFromGroup(ctx context.Context, userID string, groupID int) error {
	return c.gql(ctx, `mutation($u: String!, $g: Int!) { removeUserFromGroup(userId: $u, groupId: $g) { ok } }`,
		map[string]any{"u": userID, "g": groupID}, nil)
}

func (c *Client) User(ctx context.Context, id string) (User, error) {
	var out struct{ User User }
	err := c.gql(ctx, `query($id: String!) { user(userId: $id) { id email displayName groups { id displayName } } }`,
		map[string]any{"id": id}, &out)
	return out.User, err
}

// UserDN is the LDAP DN for a user id in LLDAP's layout.
func UserDN(baseDN, id string) string { return "uid=" + id + ",ou=people," + baseDN }

// GroupWithMembers is a group plus its member ids.
type GroupWithMembers struct {
	ID          int    `json:"id"`
	DisplayName string `json:"displayName"`
	Users       []struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
	} `json:"users"`
}

func (c *Client) GroupsWithMembers(ctx context.Context) ([]GroupWithMembers, error) {
	var out struct{ Groups []GroupWithMembers }
	err := c.gql(ctx, `query { groups { id displayName users { id displayName } } }`, nil, &out)
	return out.Groups, err
}

func (c *Client) RenameGroup(ctx context.Context, id int, name string) error {
	return c.gql(ctx, `mutation($g: UpdateGroupInput!) { updateGroup(group: $g) { ok } }`,
		map[string]any{"g": map[string]any{"id": id, "displayName": name}}, nil)
}

func (c *Client) DeleteGroup(ctx context.Context, id int) error {
	return c.gql(ctx, `mutation($id: Int!) { deleteGroup(groupId: $id) { ok } }`,
		map[string]any{"id": id}, nil)
}

// IsSystemGroup: LLDAP's built-in groups, hidden from the Postern UI.
func IsSystemGroup(name string) bool { return strings.HasPrefix(name, "lldap_") }
