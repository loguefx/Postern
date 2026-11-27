package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Setup guides for "sign in with Postern accounts". Each guide uses the field
// names exactly as the app's own settings screen shows them, in the same order,
// so it can be followed line by line.

type guideField struct {
	Label  string // exactly as the app labels it
	Value  string
	Action string // "type" (copy this in), "tick", "untick", "keep" (leave whatever is there)
	Note   string
	Secret bool
}

type guideStep struct {
	Title  string
	Where  string // where to find it in the app
	Text   string
	Fields []guideField
	Press  string // the app's button to press at the end
	Live   bool   // show the live "connected" indicator after this step
}

type guideVars struct {
	App          string
	Host, Port   string
	LoginDN      string
	LoginPass    string
	PeopleDN     string
	GroupsDN     string
	UserFilter   string // members of the allowed groups (and Admins)
	AdminFilter  string // members of Admins
	AllowedNames string // "Admins, Friends"
}

// memberOf builds a filter for "is in any of these groups".
func memberOf(groupNames []string, groupsDN string) string {
	var parts []string
	for _, n := range groupNames {
		parts = append(parts, "(memberOf="+ldap.EscapeFilter("cn="+n+","+groupsDN)+")")
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "(|" + strings.Join(parts, "") + ")"
}

func buildGuide(kind string, v guideVars) []guideStep {
	if kind == "jellyfin" {
		return jellyfinGuide(v)
	}
	return genericGuide(v)
}

func jellyfinGuide(v guideVars) []guideStep {
	return []guideStep{
		{
			Title: "Install Jellyfin's LDAP plugin",
			Where: "Jellyfin → Dashboard → Plugins → Catalog",
			Text:  `Find "LDAP Authentication", install it, then restart Jellyfin. Skip this if it's already installed.`,
		},
		{
			Title: "Connect Jellyfin to Postern",
			Where: "Jellyfin → Dashboard → Plugins → LDAP Authentication (top section)",
			Fields: []guideField{
				{Label: "LDAP Server", Value: v.Host, Action: "type", Note: "Just the address. No ldap:// in front."},
				{Label: "LDAP Port", Value: v.Port, Action: "type"},
				{Label: "Secure LDAP", Action: "untick"},
				{Label: "StartTLS", Action: "untick"},
				{Label: "Skip SSL/TLS Verification", Action: "untick"},
				{Label: "LDAP Bind User", Value: v.LoginDN, Action: "type", Note: "Jellyfin's own login to Postern, used to look people up."},
				{Label: "LDAP Bind User Password", Value: v.LoginPass, Action: "type", Secret: true},
				{Label: "LDAP Base DN for searches", Value: v.PeopleDN, Action: "type", Note: "Where Postern keeps people."},
			},
			Press: "Save and Test LDAP Server Settings",
			Live:  true,
		},
		{
			Title: "Choose who can sign in",
			Where: "Same page, next section",
			Text:  "This lets in " + v.AllowedNames + ". To change who, edit “Who can use it” above, then copy the filter again.",
			Fields: []guideField{
				{Label: "LDAP Search Filter", Value: v.UserFilter, Action: "type"},
				{Label: "LDAP Search Attributes", Value: "uid, mail", Action: "type", Note: "People can sign in with their username or email."},
				{Label: "LDAP Uid Attribute", Value: "uid", Action: "type"},
				{Label: "LDAP Username Attribute", Value: "uid", Action: "type"},
				{Label: "LDAP Password Attribute", Action: "keep"},
				{Label: "LDAP Admin Base DN", Value: v.PeopleDN, Action: "type"},
				{Label: "LDAP Admin Filter", Value: v.AdminFilter, Action: "type", Note: "Postern's Admins become Jellyfin admins. Leave it empty if you don't want that."},
			},
			Press: "Save and Test LDAP Filter Settings",
		},
		{
			Title: "Create accounts automatically",
			Where: "Same page, Jellyfin user settings",
			Fields: []guideField{
				{Label: "Enable User Creation", Action: "tick", Note: "People get a Jellyfin account the first time they sign in."},
				{Label: "Library Access", Action: "keep", Note: "Pick which libraries new people can see."},
			},
			Press: "Save",
		},
	}
}

func genericGuide(v guideVars) []guideStep {
	return []guideStep{
		{
			Title: "Find the sign-in settings in " + v.App,
			Text: `Look in ` + v.App + `'s admin settings for "LDAP", "Directory" or "External authentication". ` +
				`Apps name these fields differently, so each line below lists the usual names.`,
		},
		{
			Title: "Connect " + v.App + " to Postern",
			Fields: []guideField{
				{Label: "Server / Host", Value: v.Host, Action: "type", Note: "If it wants a single address, use ldap://" + v.Host + ":" + v.Port},
				{Label: "Port", Value: v.Port, Action: "type"},
				{Label: "SSL / TLS / Encryption", Action: "untick", Note: "Off (plain LDAP inside your home network)."},
				{Label: "Bind DN / Bind user / Manager DN", Value: v.LoginDN, Action: "type"},
				{Label: "Bind password", Value: v.LoginPass, Action: "type", Secret: true},
				{Label: "Base DN / Search base / User base", Value: v.PeopleDN, Action: "type"},
				{Label: "User filter", Value: v.UserFilter, Action: "type", Note: "Lets in " + v.AllowedNames + ". Some apps want the username inside the filter, e.g. (&(uid={username})…). Check the app's docs."},
				{Label: "Username / login attribute", Value: "uid", Action: "type"},
				{Label: "Email attribute", Value: "mail", Action: "type"},
				{Label: "Display name attribute", Value: "cn", Action: "type"},
				{Label: "Group base (if asked)", Value: v.GroupsDN, Action: "type"},
			},
			Press: "Save / Test connection",
			Live:  true,
		},
	}
}

// ---- detection ----

// detectKind asks the app what it is. Jellyfin answers /System/Info/Public without signing in.
func detectKind(ctx context.Context, appURL string) string {
	u, err := url.Parse(appURL)
	if err != nil {
		return ""
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/System/Info/Public"
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var info struct{ ProductName string }
	if json.NewDecoder(resp.Body).Decode(&info) == nil && strings.Contains(info.ProductName, "Jellyfin") {
		return "jellyfin"
	}
	return ""
}
