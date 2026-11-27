package directory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AdminsGroup is the one group Postern needs: its members can manage Postern.
// Every other group is created by you.
const AdminsGroup = "Admins"

// legacyAdminsGroup is the name early Postern builds used; it is renamed in place
// so its members keep their admin rights.
const legacyAdminsGroup = "postern_admins"

// EnsureAdminsGroup makes sure the Admins group exists and returns its id.
func EnsureAdminsGroup(ctx context.Context, c *Client) (int, error) {
	groups, err := c.Groups(ctx)
	if err != nil {
		return 0, err
	}
	var legacy *Group
	for i, g := range groups {
		if g.DisplayName == AdminsGroup {
			return g.ID, nil
		}
		if g.DisplayName == legacyAdminsGroup {
			legacy = &groups[i]
		}
	}
	if legacy != nil {
		if err := c.RenameGroup(ctx, legacy.ID, AdminsGroup); err != nil {
			return 0, fmt.Errorf("rename %s to %s: %w", legacyAdminsGroup, AdminsGroup, err)
		}
		return legacy.ID, nil
	}
	g, err := c.CreateGroup(ctx, AdminsGroup)
	return g.ID, err
}

// EnsureServiceLogin creates a read-only directory account for an app (if missing)
// and stores its generated password in secretsDir/<id>. Returns the password.
func EnsureServiceLogin(ctx context.Context, c *Client, pw Passworder, baseDN, secretsDir, id string) (string, error) {
	users, err := c.Users(ctx)
	if err != nil {
		return "", err
	}
	exists := false
	for _, u := range users {
		exists = exists || u.ID == id
	}
	if !exists {
		groups, err := c.Groups(ctx)
		if err != nil {
			return "", err
		}
		readonly := -1
		for _, g := range groups {
			if g.DisplayName == ReadonlyGroup {
				readonly = g.ID
			}
		}
		if readonly < 0 {
			return "", fmt.Errorf("LLDAP group %s not found", ReadonlyGroup)
		}
		if err := c.CreateUser(ctx, NewUser{ID: id, Email: id + "@postern.invalid", DisplayName: "App login: " + strings.TrimPrefix(id, "svc_")}); err != nil {
			return "", err
		}
		if err := c.AddUserToGroup(ctx, id, readonly); err != nil {
			return "", err
		}
	}
	path := filepath.Join(secretsDir, id)
	if b, err := os.ReadFile(path); err == nil && exists {
		return strings.TrimSpace(string(b)), nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return "", err
	}
	secret := RandomPassword()
	if err := pw.SetPassword(UserDN(baseDN, id), secret); err != nil {
		return "", err
	}
	return secret, os.WriteFile(path, []byte(secret+"\n"), 0o600)
}

// RemoveServiceLogin deletes an app's directory account and its stored password.
func RemoveServiceLogin(ctx context.Context, c *Client, secretsDir, id string) error {
	if err := c.DeleteUser(ctx, id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(secretsDir, id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// BindSecret reads a stored service-login password.
func BindSecret(secretsDir, id string) (string, error) {
	b, err := os.ReadFile(filepath.Join(secretsDir, id))
	return strings.TrimSpace(string(b)), err
}

// RotateServiceLogin gives an app's login a new random password and stores it.
func RotateServiceLogin(pw Passworder, baseDN, secretsDir, id string) (string, error) {
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return "", err
	}
	secret := RandomPassword()
	if err := pw.SetPassword(UserDN(baseDN, id), secret); err != nil {
		return "", err
	}
	return secret, os.WriteFile(filepath.Join(secretsDir, id), []byte(secret+"\n"), 0o600)
}
