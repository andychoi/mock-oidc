package entra

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/andychoi/mock-oidc/internal/jsonx"
	"github.com/andychoi/mock-oidc/internal/oauth2"
	"github.com/andychoi/mock-oidc/internal/routing"
	"github.com/andychoi/mock-oidc/internal/token"
)

func (h *Handler) token(req *oauth2.Request, sc scope) routing.Response {
	cfg := h.conf()
	if gt := strings.TrimSpace(req.FormParam("grant_type")); gt != oauth2.GrantAuthorizationCode {
		// client_credentials is opt-in: it changes who can get a token at
		// all, and most relying-party tests want it refused.
		if gt == "client_credentials" && cfg.AppOnlyOn() {
			return h.clientCredentials(req, sc, cfg)
		}
		return routing.ErrorResponse(&oauth2.Error{Code: "unsupported_grant_type",
			Description: "AADSTS70003: The app requested an unsupported grant type '" + gt + "'.", Status: http.StatusBadRequest})
	}
	tr, oerr := oauth2.ParseTokenRequest(req)
	if oerr != nil {
		return routing.ErrorResponse(oerr)
	}
	c, ok := h.codes.take(tr.Code)
	if !ok || h.now().After(c.expires) {
		return invalidGrant("AADSTS70008: The provided authorization code or refresh token has expired or was already used.")
	}
	if sc.Segment != c.segment && sc.Segment != c.tid {
		return invalidGrant("authorization code was issued for tenant path '" + c.segment + "'")
	}
	if tr.ClientID != c.req.ClientID {
		return invalidGrant("client_id does not match the authorization request")
	}
	if tr.RedirectURI != c.req.RedirectURI {
		return invalidGrant("redirect_uri does not match the authorization request")
	}
	if !h.appSecretOK(cfg, tr.ClientID, c.tid, req) {
		return invalidClientSecret()
	}
	if !pkceOK(c.req, tr.CodeVerifier) {
		return invalidGrant("AADSTS501481: The Code_Verifier does not match the code_challenge supplied in the authorization request.")
	}
	t := cfg.Tenant(c.tid)
	u := cfg.User(c.tid, c.username)
	if t == nil || u == nil {
		return invalidGrant("AADSTS50034: The user account does not exist in this directory.")
	}
	if u.Disabled() {
		return invalidGrant("AADSTS50057: The user account is disabled.")
	}
	in := TokenInput{Origin: IssuerOrigin(req), BasePath: cfg.BasePath, GraphBase: cfg.GraphBase(),
		OverageSelfHosted: cfg.OverageSelfHosted(), Tenant: t, User: u, ClientID: c.req.ClientID,
		Nonce: c.req.Nonce, Scopes: c.req.Scope, Now: h.now(), Expiry: cfg.TokenExpiry,
		MappedClaims: cfg.MappedClaims(c.req.ClientID, u), OptionalClaims: cfg.OptionalClaims(c.req.ClientID, u)}
	resp := jsonx.Obj{
		{Name: "token_type", V: "Bearer"},
		{Name: "scope", V: strings.Join(c.req.Scope, " ")},
		{Name: "expires_in", V: cfg.TokenExpiry},
		{Name: "ext_expires_in", V: cfg.TokenExpiry},
		{Name: "access_token", V: h.keys.Sign(AccessTokenClaims(in))},
	}
	if slices.Contains(c.req.Scope, "offline_access") {
		resp = append(resp, jsonx.Field{Name: "refresh_token", V: token.RandomAuthorizationCode()})
	}
	resp = append(resp, jsonx.Field{Name: "id_token", V: h.keys.Sign(IDTokenClaims(in))})
	return routing.JSON(resp)
}

func invalidGrant(description string) routing.Response {
	return routing.ErrorResponse(oauth2.InvalidGrant(description))
}

// invalidClientSecret rejects a client credential of an app that registered
// secrets, with Entra's AADSTS7000215.
func invalidClientSecret() routing.Response {
	return routing.ErrorResponse(oauth2.InvalidClient(
		"AADSTS7000215: Invalid client secret provided."))
}

// appSecretOK enforces the registered client secrets of the app matching this
// token request: an app that declares secrets must present a matching,
// unexpired client_secret (form parameter or Basic auth password). Everything
// else — an unregistered client, an app bound to another tenant, an app
// without secrets — keeps the permissive default.
func (h *Handler) appSecretOK(cfg *Config, clientID, tid string, req *oauth2.Request) bool {
	app := cfg.App(clientID, tid)
	if app == nil || len(app.Secrets) == 0 {
		return true
	}
	secret := req.FormParam("client_secret")
	if secret == "" {
		if _, pass, ok := req.BasicAuth(); ok {
			secret = pass
		}
	}
	if secret == "" {
		return false
	}
	now := h.now()
	for _, s := range app.Secrets {
		if exp, err := time.Parse(time.RFC3339, s.Expires); err == nil && now.After(exp) {
			continue // expired
		}
		if subtle.ConstantTimeCompare([]byte(s.Value), []byte(secret)) == 1 {
			return true
		}
	}
	return false
}

// pkceOK enforces PKCE when the authorize request carried a code_challenge:
// a missing or wrong code_verifier fails (S256 or plain).
func pkceOK(ar *oauth2.AuthRequest, verifier string) bool {
	if ar.CodeChallenge == "" {
		return true
	}
	if verifier == "" {
		return false
	}
	computed := verifier
	if ar.CodeChallengeMethod == "S256" {
		d := sha256.Sum256([]byte(verifier))
		computed = base64.RawURLEncoding.EncodeToString(d[:])
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(ar.CodeChallenge)) == 1
}
