package entra

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// claimRulesJSON has users with and without each source attribute, and one app
// per way of asking for a claim.
const claimRulesJSON = `{
  "tenants": [
    {"tid": "` + tidA + `", "domains": ["corp.example"]},
    {"tid": "` + tidB + `", "domains": ["partner.example"]}
  ],
  "apps": [
    {"clientId": "all", "optionalClaims": {"idToken": [
      {"name": "xms_edov"}, {"name": "email"}, {"name": "given_name"}, {"name": "family_name"}, {"name": "amr"}]}},
    {"clientId": "edov", "optionalClaims": {"idToken": [{"name": "xms_edov"}]}},
    {"clientId": "email", "optionalClaims": {"idToken": [{"name": "email"}]}},
    {"clientId": "upn", "optionalClaims": {"idToken": [{"name": "upn"}]}},
    {"clientId": "upn-ext", "optionalClaims": {"idToken": [
      {"name": "upn", "additionalProperties": ["include_externally_authenticated_upn"]}]}},
    {"clientId": "upn-ext-nohash", "optionalClaims": {"idToken": [
      {"name": "upn", "additionalProperties": ["include_externally_authenticated_upn_without_hash"]}]}},
    {"clientId": "plain"}
  ],
  "users": [
    {"username": "jane", "tid": "` + tidA + `", "name": "Jane Kim", "givenName": "Jane", "surname": "Kim",
     "email": "jane@corp.example", "emailVerified": true, "amr": ["pwd", "mfa"]},
    {"username": "unverified", "tid": "` + tidA + `", "email": "unverified@corp.example", "emailVerified": false},
    {"username": "unknown", "tid": "` + tidA + `", "email": "unknown@corp.example"},
    {"username": "nomail", "tid": "` + tidA + `", "emailVerified": true},
    {"username": "riley", "tid": "` + tidA + `", "homeTid": "` + tidB + `", "email": "riley@partner.example", "emailVerified": true}
  ]
}`

// ruledClaims are the claims whose presence depends on a scope, an optional
// claim, or the kind of account.
var ruledClaims = []string{"name", "preferred_username", "oid", "email", "xms_edov", "amr", "given_name", "family_name", "upn"}

// Each case lists every ruled claim the ID token has, so an extra claim fails
// like a missing one.
func TestIDTokenClaimRules(t *testing.T) {
	h := New(mustConfig(t, claimRulesJSON))
	oid := func(username string) string { return h.conf().User(tidA, username).OID }
	profile := func(username, name, signIn string, more map[string]any) map[string]any {
		want := map[string]any{"name": name, "preferred_username": signIn, "oid": oid(username)}
		for k, v := range more {
			want[k] = v
		}
		return want
	}
	amr := []any{"pwd", "mfa"}
	const janeMail, rileyMail = "jane@corp.example", "riley@partner.example"
	cases := map[string]struct {
		user, client, scope string
		want                map[string]any
	}{
		"unregistered app, openid only": {"jane", "stranger", "openid", map[string]any{}},
		"registered app, openid only":   {"jane", "plain", "openid", map[string]any{}},
		"unregistered app, all scopes": {"jane", "stranger", "openid profile email",
			profile("jane", "Jane Kim", janeMail, map[string]any{"email": janeMail})},
		"profile without email": {"jane", "stranger", "openid profile", profile("jane", "Jane Kim", janeMail, nil)},
		"email without profile": {"jane", "stranger", "openid email", map[string]any{"email": janeMail}},

		"optional claims, all scopes": {"jane", "all", "openid profile email", profile("jane", "Jane Kim", janeMail,
			map[string]any{"email": janeMail, "xms_edov": true, "amr": amr, "given_name": "Jane", "family_name": "Kim"})},
		"optional names need profile": {"jane", "all", "openid",
			map[string]any{"email": janeMail, "xms_edov": true, "amr": amr}},
		"optional claims of a user without the attributes": {"unknown", "all", "openid profile email",
			profile("unknown", "unknown", "unknown@corp.example", map[string]any{"email": "unknown@corp.example"})},

		"optional email needs no scope":   {"jane", "email", "openid", map[string]any{"email": janeMail}},
		"xms_edov needs an email claim":   {"jane", "edov", "openid", map[string]any{}},
		"xms_edov with the email scope":   {"jane", "edov", "openid email", map[string]any{"email": janeMail, "xms_edov": true}},
		"xms_edov of an unverified email": {"unverified", "edov", "openid email", map[string]any{"email": "unverified@corp.example", "xms_edov": false}},
		"xms_edov of an unknown state":    {"unknown", "edov", "openid email", map[string]any{"email": "unknown@corp.example"}},
		"xms_edov without an address":     {"nomail", "all", "openid email", map[string]any{}},

		"guest email by default":          {"riley", "stranger", "openid", map[string]any{"email": rileyMail}},
		"guest xms_edov by email default": {"riley", "edov", "openid", map[string]any{"email": rileyMail, "xms_edov": true}},

		"guest upn is the home address": {"riley", "upn", "openid profile",
			profile("riley", "riley", rileyMail, map[string]any{"email": rileyMail, "upn": rileyMail})},
		"guest upn, external form": {"riley", "upn-ext", "openid profile",
			profile("riley", "riley", rileyMail, map[string]any{"email": rileyMail, "upn": "riley_partner.example#EXT#@corp.example"})},
		"guest upn, external form without hash": {"riley", "upn-ext-nohash", "openid profile",
			profile("riley", "riley", rileyMail, map[string]any{"email": rileyMail, "upn": "riley_partner.example_EXT_@corp.example"})},
		"member upn ignores the external form": {"jane", "upn-ext-nohash", "openid profile",
			profile("jane", "Jane Kim", janeMail, map[string]any{"upn": janeMail})},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			id, access := codeFlowTokens(t, h, tidA, tc.user, tc.client, tc.scope)
			got := map[string]any{}
			for _, k := range ruledClaims {
				if v, has := id[k]; has {
					got[k] = v
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("claims = %v\nwant     %v", got, tc.want)
			}
			// tid names no scope in Microsoft's reference, and sub is standard.
			if id["tid"] != tidA || id["sub"] != PairwiseSub(tc.client, oid(tc.user)) {
				t.Errorf("tid = %v, sub = %v", id["tid"], id["sub"])
			}
			// Graph finds the user by the access token's oid, whatever the scope.
			if access["oid"] != oid(tc.user) || access["name"] == nil || access["preferred_username"] == nil {
				t.Errorf("access token lost a claim: %v", access)
			}
		})
	}
}

// mint-token follows the same rules: its default scope is openid profile
// email, and a narrower scope drops the claims.
func TestMintTokenFollowsClaimRules(t *testing.T) {
	h := New(mustConfig(t, claimRulesJSON))
	mint := func(form string) map[string]any {
		resp := serve(h, http.MethodPost, "http://mock.test/entra/_entra/mint-token", "tid="+tidA+"&username=jane&"+form)
		if resp.Status != http.StatusOK {
			t.Fatalf("mint %s: %d %s", form, resp.Status, resp.Body)
		}
		return jwtClaims(t, decodeBody(t, resp)["id_token"].(string))
	}
	byDefault := mint("clientId=edov")
	if byDefault["oid"] == nil || byDefault["email"] == nil || byDefault["xms_edov"] != true || byDefault["given_name"] != nil {
		t.Errorf("default scope: %v", byDefault)
	}
	narrow := mint("clientId=edov&scope=" + url.QueryEscape("openid"))
	for _, k := range ruledClaims {
		if v, has := narrow[k]; has {
			t.Errorf("scope openid: %s = %v, want it absent", k, v)
		}
	}
}

func TestClaimsSupportedListsEveryOptionalClaim(t *testing.T) {
	h := New(mustConfig(t, claimRulesJSON))
	resp := serve(h, http.MethodGet, "http://mock.test/entra/organizations/v2.0/.well-known/openid-configuration", "")
	supported := map[any]bool{}
	for _, c := range decodeBody(t, resp)["claims_supported"].([]any) {
		supported[c] = true
	}
	for _, c := range []string{"acct", "upn", "email", "xms_edov", "amr", "given_name", "family_name"} {
		if !supported[c] {
			t.Errorf("claims_supported lacks %s", c)
		}
	}
}

// The rules are for ID tokens. The access token keeps the user's claims.
func TestAccessTokenIgnoresClaimRules(t *testing.T) {
	h := New(mustConfig(t, claimRulesJSON))
	_, access := codeFlowTokens(t, h, tidA, "jane", "stranger", "openid")
	want := map[string]any{"given_name": "Jane", "family_name": "Kim", "xms_edov": true, "amr": []any{"pwd", "mfa"}, "email": nil}
	for k, v := range want {
		if !reflect.DeepEqual(access[k], v) {
			t.Errorf("%s = %v, want %v", k, access[k], v)
		}
	}
}

// The two upn properties are the only additional properties the mock acts on.
func TestAdditionalPropertiesValidation(t *testing.T) {
	const ext, noHash = `"include_externally_authenticated_upn"`, `"include_externally_authenticated_upn_without_hash"`
	for name, tc := range map[string]struct{ entry, wantErr string }{
		"other property": {`{"name": "upn", "additionalProperties": ["emit_as_roles"]}`,
			`optional claim "upn": unsupported additional property "emit_as_roles"`},
		"on another claim": {`{"name": "email", "additionalProperties": [` + ext + `]}`,
			`optional claim "email": additionalProperties are not supported`},
		"both forms": {`{"name": "upn", "additionalProperties": [` + ext + `, ` + noHash + `]}`,
			`optional claim "upn": use one of`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(appConfig(`{"clientId": "a", "optionalClaims": {"idToken": [` + tc.entry + `]}}`)))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
