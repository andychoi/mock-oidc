package entra

import (
	"errors"
	"fmt"
	"maps"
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

// The additional properties of upn. For a guest, both select the UPN in the
// inviting tenant instead of the home address. The second writes the hash
// marks as underscores.
const (
	upnExternal       = "include_externally_authenticated_upn"
	upnExternalNoHash = "include_externally_authenticated_upn_without_hash"
)

// optionalClaimValues are the supported optional claims, with the conditions
// Microsoft documents for each. props are the entry's additional properties. A
// nil value leaves the claim out of the token.
var optionalClaimValues = map[string]func(in TokenInput, props []string) any{
	"acct": func(in TokenInput, _ []string) any {
		if in.User.Guest() {
			return 1
		}
		return 0
	},
	"amr": func(in TokenInput, _ []string) any {
		if len(in.User.AMR) == 0 {
			return nil
		}
		return in.User.AMR
	},
	"email":       func(in TokenInput, _ []string) any { return textClaim(idTokenEmail(in)) },
	"family_name": func(in TokenInput, _ []string) any { return profileClaim(in, in.User.Surname) },
	"given_name":  func(in TokenInput, _ []string) any { return profileClaim(in, in.User.GivenName) },
	"upn":         func(in TokenInput, props []string) any { return profileClaim(in, upnClaim(in, props)) },
	"xms_edov": func(in TokenInput, _ []string) any {
		if in.User.EmailVerified == nil || idTokenEmail(in) == "" {
			return nil
		}
		return *in.User.EmailVerified
	},
}

func textClaim(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func profileClaim(in TokenInput, v string) any {
	if !in.granted("profile") {
		return nil
	}
	return textClaim(v)
}

// upnClaim is the upn value. The additional properties change it for guests
// only.
func upnClaim(in TokenInput, props []string) string {
	if in.User.Guest() {
		switch upn := in.User.PrincipalName(in.Tenant); {
		case slices.Contains(props, upnExternal):
			return upn
		case slices.Contains(props, upnExternalNoHash):
			return strings.ReplaceAll(upn, "#", "_")
		}
	}
	return in.User.SignInName(in.Tenant)
}

// idTokenEmail is the email claim, or "" when the ID token has none: the user
// has no address, or is a member and neither the email scope nor the app's
// optional claims ask for it.
func idTokenEmail(in TokenInput) string {
	listed := slices.ContainsFunc(in.OptionalClaims, func(oc OptionalClaim) bool { return oc.Name == "email" })
	if listed || in.granted("email") || in.User.Guest() {
		return in.User.Email
	}
	return ""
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
	if optionalClaimValues[oc.Name] == nil {
		if reservedClaims[oc.Name] {
			return fmt.Errorf("optional claim %q needs no opt-in: Entra mode emits it without optionalClaims", oc.Name)
		}
		return fmt.Errorf("unsupported optional claim %q; the supported ones are %s",
			oc.Name, strings.Join(slices.Sorted(maps.Keys(optionalClaimValues)), ", "))
	}
	if oc.Source != nil {
		return fmt.Errorf("optional claim %q: source must be null; directory extensions are not supported", oc.Name)
	}
	if oc.Name != "upn" && len(oc.AdditionalProperties) > 0 {
		return fmt.Errorf("optional claim %q: additionalProperties are not supported", oc.Name)
	}
	for _, p := range oc.AdditionalProperties {
		if p != upnExternal && p != upnExternalNoHash {
			return fmt.Errorf("optional claim %q: unsupported additional property %q", oc.Name, p)
		}
	}
	if slices.Contains(oc.AdditionalProperties, upnExternal) && slices.Contains(oc.AdditionalProperties, upnExternalNoHash) {
		return fmt.Errorf("optional claim %q: use one of %s and %s, not both", oc.Name, upnExternal, upnExternalNoHash)
	}
	return nil
}
