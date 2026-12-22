package entra

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OptionalClaims is an app registration's optionalClaims manifest property
// (docs/entra/05-app-registrations-design.md §3). Only IDToken entries are
// supported. The other two lists exist so that a manifest with entries in them
// is refused with a reason instead of being ignored.
type OptionalClaims struct {
	IDToken     []OptionalClaim `json:"idToken"`
	AccessToken []OptionalClaim `json:"accessToken"`
	SAML2Token  []OptionalClaim `json:"saml2Token"`
}

// OptionalClaim is one manifest entry. Essential never changes what is
// emitted, as in Entra.
type OptionalClaim struct {
	Name                 string   `json:"name"`
	Source               *string  `json:"source"`
	Essential            bool     `json:"essential"`
	AdditionalProperties []string `json:"additionalProperties"`
}

// optionalClaimValues are the supported optional claims. A nil value leaves
// the claim out of the token.
var optionalClaimValues = map[string]func(in TokenInput) any{
	"acct": func(in TokenInput) any {
		if in.User.Guest() {
			return 1
		}
		return 0
	},
	"upn": func(in TokenInput) any {
		if !slices.Contains(in.Scopes, "profile") {
			return nil
		}
		return in.User.PrincipalName(in.Tenant)
	},
}

// OptionalClaims returns the optional ID token claims of clientID for u. An
// app pinned to a tenant applies them to that tenant's users only.
func (c *Config) OptionalClaims(clientID string, u *User) []OptionalClaim {
	if a := c.App(clientID, u.TID); a != nil {
		return a.OptionalClaims.IDToken
	}
	return nil
}

// normalizeOptionalClaims refuses every manifest entry the mock does not act
// on.
func normalizeOptionalClaims(a *App) error {
	if len(a.OptionalClaims.AccessToken) > 0 {
		return fmt.Errorf("app %s: optionalClaims.accessToken is not supported; only idToken is", a.ClientID)
	}
	if len(a.OptionalClaims.SAML2Token) > 0 {
		return fmt.Errorf("app %s: optionalClaims.saml2Token is not supported; only idToken is", a.ClientID)
	}
	seen := map[string]bool{}
	for i := range a.OptionalClaims.IDToken {
		oc := &a.OptionalClaims.IDToken[i]
		oc.Name = strings.TrimSpace(oc.Name)
		if err := oc.validate(); err != nil {
			return fmt.Errorf("app %s: optionalClaims.idToken[%d]: %w", a.ClientID, i, err)
		}
		if seen[oc.Name] {
			return fmt.Errorf("app %s: duplicate optional claim %q", a.ClientID, oc.Name)
		}
		seen[oc.Name] = true
		if slices.ContainsFunc(a.Claims, func(m ClaimMapping) bool { return m.Name == oc.Name }) {
			return fmt.Errorf("app %s: claim %q is in both claims and optionalClaims", a.ClientID, oc.Name)
		}
	}
	return nil
}

func (oc *OptionalClaim) validate() error {
	if oc.Name == "" {
		return errors.New("name is required")
	}
	if reservedClaims[oc.Name] {
		return fmt.Errorf("optional claim %q needs no opt-in: Entra mode emits it without optionalClaims", oc.Name)
	}
	if optionalClaimValues[oc.Name] == nil {
		return fmt.Errorf("unsupported optional claim %q; acct and upn are supported", oc.Name)
	}
	if oc.Source != nil {
		return fmt.Errorf("optional claim %q: source must be null; directory extensions are not supported", oc.Name)
	}
	if len(oc.AdditionalProperties) > 0 {
		return fmt.Errorf("optional claim %q: additionalProperties are not supported", oc.Name)
	}
	return nil
}
