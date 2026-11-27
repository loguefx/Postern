package directory

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// Passworder sets passwords over LDAP (RFC 3062 Password Modify), bound as the admin.
type Passworder struct {
	URL, AdminDN, AdminPass string
}

func (p Passworder) SetPassword(userDN, newPass string) error {
	conn, err := ldap.DialURL(p.URL)
	if err != nil {
		return fmt.Errorf("ldap dial: %w", err)
	}
	defer conn.Close()
	if err := conn.Bind(p.AdminDN, p.AdminPass); err != nil {
		return fmt.Errorf("ldap bind: %w", err)
	}
	_, err = conn.PasswordModify(ldap.NewPasswordModifyRequest(userDN, "", newPass))
	if err != nil {
		return fmt.Errorf("ldap password modify %s: %w", userDN, err)
	}
	return nil
}

// RandomPassword returns a 32-byte URL-safe secret.
func RandomPassword() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// CheckPassword verifies a user's password by binding as them.
func (p Passworder) CheckPassword(userDN, pass string) error {
	if pass == "" {
		// An empty password would be an anonymous bind, which "succeeds".
		return errors.New("empty password")
	}
	conn, err := ldap.DialURL(p.URL)
	if err != nil {
		return fmt.Errorf("ldap dial: %w", err)
	}
	defer conn.Close()
	return conn.Bind(userDN, pass)
}
