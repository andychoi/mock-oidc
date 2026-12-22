package entra

import (
	"errors"
	"fmt"
	"strings"

	"github.com/andychoi/mock-oidc/internal/jsonx"
)

// This file exposes the Entra-mode state and the admin actions the admin UI
// (internal/adminui) renders. Mutations run through the copy-on-write Store,
// so a runtime-edited config keeps every startup invariant; edits are
// in-memory only and Reset restores the config seed.

// AdminSnapshot renders the full Entra-mode state for the admin UI: the
// current tenants and users, the current consents, and the published key
// kids.
func (h *Handler) AdminSnapshot() any {
	cfg := h.conf()
	tenants := jsonx.Arr{}
	for _, t := range cfg.Tenants {
		tenants = append(tenants, jsonx.Obj{
			{Name: "tid", V: t.TID},
			{Name: "name", V: t.Name},
			{Name: "domains", V: t.Domains},
			{Name: "groupClaimFormat", V: t.GroupClaimFormat},
			{Name: "groupLimit", V: t.GroupLimit},
			{Name: "consentRequired", V: t.ConsentRequired},
			{Name: "groups", V: tenantGroups(t)},
		})
	}
	users := jsonx.Arr{}
	for _, u := range cfg.Users {
		users = append(users, jsonx.Obj{
			{Name: "username", V: u.Username},
			{Name: "tid", V: u.TID},
			{Name: "oid", V: u.OID},
			{Name: "name", V: u.Name},
			{Name: "email", V: u.Email},
			{Name: "emailVerified", V: u.EmailVerified},
			{Name: "groups", V: u.Groups},
			{Name: "dynamicGroups", V: u.DynamicGroups()},
			{Name: "amr", V: u.AMR},
			{Name: "admin", V: u.Admin},
			{Name: "error", V: u.Error},
			{Name: "mfa", V: u.MFA},
			{Name: "homeTid", V: u.HomeTID},
			{Name: "givenName", V: u.GivenName},
			{Name: "surname", V: u.Surname},
			{Name: "upn", V: u.UPN},
			{Name: "accountEnabled", V: u.Enabled()},
			{Name: "jobTitle", V: u.JobTitle},
			{Name: "officeLocation", V: u.OfficeLocation},
			{Name: "businessPhones", V: u.BusinessPhones},
			{Name: "mobilePhone", V: u.MobilePhone},
			{Name: "preferredLanguage", V: u.PreferredLanguage},
			{Name: "roles", V: u.Roles},
			{Name: "wids", V: u.WIDs},
			{Name: "manager", V: u.Manager},
			{Name: "department", V: u.Department},
			{Name: "companyName", V: u.CompanyName},
			{Name: "employeeId", V: u.EmployeeID},
			{Name: "onPremisesExtensionAttributes", V: jsonx.Obj{
				{Name: "extensionAttribute1", V: u.ExtensionAttributes.ExtensionAttribute1},
				{Name: "extensionAttribute2", V: u.ExtensionAttributes.ExtensionAttribute2},
				{Name: "extensionAttribute3", V: u.ExtensionAttributes.ExtensionAttribute3},
			}},
		})
	}
	consents := jsonx.Arr{}
	for _, c := range h.consents.List() {
		consents = append(consents, jsonx.Obj{
			{Name: "clientId", V: c.ClientID},
			{Name: "tid", V: c.TID},
		})
	}
	apps := jsonx.Arr{}
	for _, a := range cfg.Apps {
		apps = append(apps, AppObj(a))
	}
	return jsonx.Obj{
		{Name: "basePath", V: cfg.BasePath},
		{Name: "defaultGroupLimit", V: cfg.DefaultGroupLimit},
		{Name: "tokenExpiry", V: cfg.TokenExpiry},
		{Name: "ignoreLoginHint", V: cfg.IgnoreLoginHint},
		{Name: "graph", V: jsonx.Obj{
			{Name: "enabled", V: cfg.GraphOn()},
			{Name: "basePath", V: cfg.GraphBase()},
			{Name: "userinfo", V: cfg.UserInfoOn()},
			{Name: "appOnly", V: cfg.AppOnlyOn()},
			{Name: "overageSelfHosted", V: cfg.OverageSelfHosted()},
		}},
		{Name: "apps", V: apps},
		{Name: "tenants", V: tenants},
		{Name: "users", V: users},
		{Name: "consents", V: consents},
		{Name: "keys", V: jsonx.Obj{
			{Name: "activeKid", V: h.keys.ActiveKid()},
			{Name: "publishedKids", V: h.keys.PublishedKids()},
		}},
	}
}

// tenantGroups renders a tenant's declared groups: the object ID a group
// claim will carry (oid), plus the configured metadata as-is, so the admin UI
// can round-trip it on a tenant save without pinning derived values.
func tenantGroups(t Tenant) jsonx.Arr {
	out := jsonx.Arr{}
	for _, g := range t.Groups {
		out = append(out, jsonx.Obj{
			{Name: "name", V: g.Name},
			{Name: "description", V: g.Description},
			{Name: "oid", V: t.GroupOID(g.Name)},
			{Name: "configuredOid", V: g.OID},
			{Name: "mailNickname", V: g.MailNickname},
			{Name: "mail", V: g.Mail},
			{Name: "securityEnabled", V: g.SecurityEnabled},
			{Name: "mailEnabled", V: g.MailEnabled},
			{Name: "membershipRule", V: g.MembershipRule},
		})
	}
	return out
}

// AdminGraphEnabled reports whether the Graph surface is serving.
func (h *Handler) AdminGraphEnabled() bool { return h.conf().GraphOn() }

// AdminSetGraphEnabled turns the Graph surface on or off at runtime.
func (h *Handler) AdminSetGraphEnabled(v bool) error { return h.store.SetGraphEnabled(v) }

// AdminCreateTenant adds a tenant (validation errors return as-is).
func (h *Handler) AdminCreateTenant(t Tenant) error { return h.store.CreateTenant(t) }

// AdminUpdateTenant replaces the editable fields of tenant tid.
func (h *Handler) AdminUpdateTenant(tid string, t Tenant) error { return h.store.UpdateTenant(tid, t) }

// AdminDeleteTenant removes a tenant, its users and its consents.
func (h *Handler) AdminDeleteTenant(tid string) error {
	if err := h.store.DeleteTenant(tid); err != nil {
		return err
	}
	h.consents.RemoveTenant(tid)
	return nil
}

// AdminCreateUser adds a user.
func (h *Handler) AdminCreateUser(u User) error { return h.store.CreateUser(u) }

// AdminUpdateUser replaces the editable fields of the user username in tid.
func (h *Handler) AdminUpdateUser(tid, username string, u User) error {
	return h.store.UpdateUser(tid, username, u)
}

// AdminDeleteUser removes the user username from tenant tid.
func (h *Handler) AdminDeleteUser(tid, username string) error {
	return h.store.DeleteUser(tid, username)
}

// AdminCreateApp registers an app and returns it as stored, with the
// generated client ID and object ID filled in.
func (h *Handler) AdminCreateApp(a App) (App, error) { return h.store.CreateApp(a, h.now()) }

// AdminUpdateApp replaces the registration fields of app clientID (secrets are
// preserved; see Store.UpdateApp).
func (h *Handler) AdminUpdateApp(clientID string, a App) error {
	return h.store.UpdateApp(clientID, a)
}

// AdminDeleteApp removes the app registration and its consents.
func (h *Handler) AdminDeleteApp(clientID string) error {
	if err := h.store.DeleteApp(clientID); err != nil {
		return err
	}
	h.consents.RemoveClient(clientID)
	return nil
}

// AdminAddAppSecret adds a client secret to app clientID and returns it with
// its one-time value.
func (h *Handler) AdminAddAppSecret(clientID, description, expires string) (AppSecret, error) {
	return h.store.AddAppSecret(clientID, description, expires, h.now())
}

// AdminDeleteAppSecret removes one secret of app clientID by its secret ID.
func (h *Handler) AdminDeleteAppSecret(clientID, secretID string) error {
	return h.store.DeleteAppSecret(clientID, secretID)
}

// AppObj renders one app registration for the admin API: the AdminSnapshot
// entries and the create-app response use the same shape. Secret values are
// included (a deliberate mock divergence — Entra never shows them again).
func AppObj(a App) jsonx.Obj {
	secrets := jsonx.Arr{}
	for _, s := range a.Secrets {
		secrets = append(secrets, AppSecretObj(s))
	}
	redirects := jsonx.Arr{}
	for _, r := range a.RedirectURIs {
		redirects = append(redirects, jsonx.Obj{
			{Name: "platform", V: r.Platform},
			{Name: "uri", V: r.URI},
		})
	}
	claims := jsonx.Arr{}
	for _, m := range a.Claims {
		claims = append(claims, jsonx.Obj{{Name: "name", V: m.Name}, {Name: "source", V: m.Source}})
	}
	// Entra's manifest shape. The parts normalizeOptionalClaims refuses are
	// always empty.
	optional := jsonx.Arr{}
	for _, oc := range a.OptionalClaims.IDToken {
		optional = append(optional, jsonx.Obj{
			{Name: "name", V: oc.Name},
			{Name: "source", V: nil},
			{Name: "essential", V: oc.Essential},
			{Name: "additionalProperties", V: oc.AdditionalProperties},
		})
	}
	return jsonx.Obj{
		{Name: "clientId", V: a.ClientID},
		{Name: "name", V: a.Name},
		{Name: "tid", V: a.TID},
		{Name: "objectId", V: a.ObjectID},
		{Name: "signInAudience", V: a.SignInAudience},
		{Name: "redirectUris", V: redirects},
		{Name: "roles", V: a.Roles},
		{Name: "claims", V: claims},
		{Name: "optionalClaims", V: jsonx.Obj{
			{Name: "idToken", V: optional},
			{Name: "accessToken", V: jsonx.Arr{}},
			{Name: "saml2Token", V: jsonx.Arr{}},
		}},
		{Name: "secrets", V: secrets},
		{Name: "createdOn", V: a.CreatedOn},
	}
}

// AppSecretObj renders one client secret (value included; see AppObj).
func AppSecretObj(s AppSecret) jsonx.Obj {
	return jsonx.Obj{
		{Name: "id", V: s.ID},
		{Name: "description", V: s.Description},
		{Name: "value", V: s.Value},
		{Name: "expires", V: s.Expires},
		{Name: "createdOn", V: s.CreatedOn},
	}
}

// AdminRevokeConsent removes one consent (seeded consents return on Reset).
func (h *Handler) AdminRevokeConsent(clientID, tid string) { h.consents.Remove(clientID, tid) }

// AdminResetToSeed restores tenants, users and consents to the config seed
// (signing keys are untouched). Broader than the consents-only _entra/reset
// test endpoint, which keeps its documented contract.
func (h *Handler) AdminResetToSeed() {
	h.store.Reset()
	h.consents.Reset()
}

// AdminRotateKeys rotates the signing key set and returns the new kid (same
// as POST _entra/rotate-keys).
func (h *Handler) AdminRotateKeys() string { return h.keys.Rotate() }

// MintInput is a token request for a configured account. An empty ClientID
// means "mock"; an empty Scope (space-separated) means "openid profile email".
type MintInput struct {
	TID, Username, ClientID, Scope string
}

// MintedToken is the token pair AdminMintToken issues.
type MintedToken struct {
	TokenType   string
	ExpiresIn   int64
	Scope       string
	AccessToken string
	IDToken     string
}

// Obj renders the token response body of POST _entra/mint-token.
func (t MintedToken) Obj() jsonx.Obj {
	return jsonx.Obj{
		{Name: "token_type", V: t.TokenType},
		{Name: "expires_in", V: t.ExpiresIn},
		{Name: "scope", V: t.Scope},
		{Name: "access_token", V: t.AccessToken},
		{Name: "id_token", V: t.IDToken},
	}
}

var errAccountDisabled = errors.New("account is disabled")

// AdminMintToken issues access and ID tokens for a configured, enabled
// account without the sign-in UI. issuerOrigin is IssuerOrigin(req) of the
// calling request. An unknown account wraps ErrNotFound; a disabled one
// (accountEnabled: false or error: invalid_grant, as at the token endpoint)
// wraps errAccountDisabled.
func (h *Handler) AdminMintToken(issuerOrigin string, in MintInput) (MintedToken, error) {
	cfg := h.conf()
	u := cfg.User(in.TID, in.Username)
	if u == nil {
		return MintedToken{}, fmt.Errorf("user %s in tenant %s: %w", in.Username, in.TID, ErrNotFound)
	}
	if u.Disabled() {
		return MintedToken{}, fmt.Errorf("user %s in tenant %s: %w", in.Username, in.TID, errAccountDisabled)
	}
	clientID := in.ClientID
	if clientID == "" {
		clientID = "mock"
	}
	scopes := strings.Fields(in.Scope)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	ti := TokenInput{Origin: issuerOrigin, BasePath: cfg.BasePath, GraphBase: cfg.GraphBase(),
		OverageSelfHosted: cfg.OverageSelfHosted(), Tenant: cfg.Tenant(u.TID), User: u,
		ClientID: clientID, Scopes: scopes, Now: h.now(), Expiry: cfg.TokenExpiry,
		MappedClaims: cfg.MappedClaims(clientID, u), OptionalClaims: cfg.OptionalClaims(clientID, u)}
	return MintedToken{
		TokenType:   "Bearer",
		ExpiresIn:   cfg.TokenExpiry,
		Scope:       strings.Join(scopes, " "),
		AccessToken: h.keys.Sign(AccessTokenClaims(ti)),
		IDToken:     h.keys.Sign(IDTokenClaims(ti)),
	}, nil
}
