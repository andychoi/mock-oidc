package entra

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// optionalClaimsJSON has one member and two guests in tenant A, one member in
// tenant B, and one app per way of configuring optional claims.
const optionalClaimsJSON = `{
  "tenants": [
    {"tid": "` + tidA + `", "domains": ["corp.example"]},
    {"tid": "` + tidB + `", "domains": ["partner.example"]}
  ],
  "apps": [
    {"clientId": "both", "optionalClaims": {"idToken": [{"name": "acct"},
      {"name": "upn", "additionalProperties": ["include_externally_authenticated_upn"]}]}},
    {"clientId": "acct-only", "optionalClaims": {"idToken": [
      {"name": "acct", "source": null, "essential": true, "additionalProperties": []}],
      "accessToken": [], "saml2Token": []}},
    {"clientId": "pinned", "tid": "` + tidA + `", "optionalClaims": {"idToken": [{"name": "acct"},
      {"name": "upn", "additionalProperties": ["include_externally_authenticated_upn"]}]}},
    {"clientId": "plain"},
    {"clientId": "mapped", "claims": [
      {"name": "acct", "source": "user.department"}, {"name": "upn", "source": "user.employeeId"}]}
  ],
  "users": [
    {"username": "jane", "tid": "` + tidA + `", "upn": "jane.kim@corp.example", "email": "jane@corp.example",
     "department": "HR", "employeeId": "E1"},
    {"username": "riley", "tid": "` + tidA + `", "homeTid": "` + tidB + `", "email": "riley@partner.example"},
    {"username": "kit", "tid": "` + tidA + `", "homeTid": "` + tidUndeclared + `", "upn": "KIT_other.example#ext#@corp.example"},
    {"username": "pat", "tid": "` + tidB + `", "email": "pat@partner.example"}
  ]
}`

// tidUndeclared is a home tenant the config does not declare.
const tidUndeclared = "9188040d-6c67-4c5b-b112-36a304b66dad"

// codeFlowTokens signs an account in over HTTP on the organizations endpoint
// and returns the ID and access token claims.
func codeFlowTokens(t *testing.T, h *Handler, tid, username, clientID, scope string) (id, access map[string]any) {
	t.Helper()
	base := "http://mock.test/entra/organizations/oauth2/v2.0/"
	redirect := url.QueryEscape("http://localhost/cb")
	resp := serve(h, http.MethodPost, base+"authorize?response_type=code&client_id="+clientID+
		"&redirect_uri="+redirect+"&scope="+url.QueryEscape(scope)+"&state=s", "tid="+tid+"&username="+username)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("sign-in %s: %d %s", username, resp.Status, resp.Body)
	}
	resp = serve(h, http.MethodPost, base+"token", "grant_type=authorization_code&client_id="+clientID+
		"&code="+url.QueryEscape(loc.Query().Get("code"))+"&redirect_uri="+redirect)
	if resp.Status != http.StatusOK {
		t.Fatalf("redeem %s: %d %s", username, resp.Status, resp.Body)
	}
	body := decodeBody(t, resp)
	return jwtClaims(t, body["id_token"].(string)), jwtClaims(t, body["access_token"].(string))
}

func TestOptionalClaimsInIDToken(t *testing.T) {
	h := New(mustConfig(t, optionalClaimsJSON))
	const all = "openid profile email"
	cases := map[string]struct {
		tid, user, client, scope string
		acct, upn                any // nil means the claim is absent
	}{
		"member":                       {tidA, "jane", "both", all, 0.0, "jane.kim@corp.example"},
		"guest":                        {tidA, "riley", "both", all, 1.0, "riley_partner.example#EXT#@corp.example"},
		"guest with a configured upn":  {tidA, "kit", "both", all, 1.0, "kit_other.example#EXT#@corp.example"},
		"upn needs the profile scope":  {tidA, "jane", "both", "openid email", 0.0, nil},
		"acct without upn":             {tidA, "jane", "acct-only", all, 0.0, nil},
		"unregistered app":             {tidA, "riley", "stranger", all, nil, nil},
		"registered without the claim": {tidA, "riley", "plain", all, nil, nil},
		"pinned app, own tenant":       {tidA, "riley", "pinned", all, 1.0, "riley_partner.example#EXT#@corp.example"},
		"pinned app, other tenant":     {tidB, "pat", "pinned", all, nil, nil},
		"claims mapping of the names":  {tidA, "jane", "mapped", all, "HR", "E1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			id, access := codeFlowTokens(t, h, tc.tid, tc.user, tc.client, tc.scope)
			if id["acct"] != tc.acct || id["upn"] != tc.upn {
				t.Errorf("acct = %v (%T), upn = %v; want %v, %v", id["acct"], id["acct"], id["upn"], tc.acct, tc.upn)
			}
			for _, k := range []string{"acct", "upn", "idp"} {
				if v, has := access[k]; has {
					t.Errorf("access token carries %s = %v", k, v)
				}
			}
		})
	}
}

// Without optional claims, the ID token has the default claims only.
func TestUnregisteredAppIDTokenClaimSet(t *testing.T) {
	h := New(mustConfig(t, optionalClaimsJSON))
	id, _ := codeFlowTokens(t, h, tidA, "jane", "stranger", "openid profile email")
	want := map[string]bool{"iss": true, "aud": true, "iat": true, "nbf": true, "exp": true, "tid": true, "oid": true,
		"sub": true, "ver": true, "name": true, "preferred_username": true, "uti": true, "email": true}
	got := map[string]bool{}
	for k := range id {
		got[k] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims = %v, want %v", got, want)
	}
	if id["preferred_username"] != "jane.kim@corp.example" {
		t.Errorf("preferred_username = %v", id["preferred_username"])
	}
}

func TestGuestIDPClaim(t *testing.T) {
	h := New(mustConfig(t, optionalClaimsJSON))
	for user, home := range map[string]any{
		"jane":  nil,
		"riley": "http://mock.test/entra/" + tidB + "/v2.0",
		"kit":   "http://mock.test/entra/" + tidUndeclared + "/v2.0",
	} {
		id, _ := codeFlowTokens(t, h, tidA, user, "stranger", "openid profile email")
		if id["idp"] != home {
			t.Errorf("%s idp = %v, want %v", user, id["idp"], home)
		}
		if id["iss"] != "http://mock.test/entra/"+tidA+"/v2.0" || id["tid"] != tidA {
			t.Errorf("%s iss = %v tid = %v, want the resource tenant", user, id["iss"], id["tid"])
		}
	}
	id, _ := codeFlowTokens(t, h, tidA, "riley", "stranger", "openid profile email")
	if id["preferred_username"] != "riley@partner.example" {
		t.Errorf("guest preferred_username = %v, want the home sign-in name", id["preferred_username"])
	}
}

func TestGuestInGraph(t *testing.T) {
	h := New(mustConfig(t, optionalClaimsJSON))
	tok := graphToken(t, h, tidA, "jane")
	names := func(query string) []string {
		resp := callGraph(t, h, http.MethodGet, "/v1.0/users?"+query, tok, "")
		if resp.Status != http.StatusOK {
			t.Fatalf("%s: %d %s", query, resp.Status, resp.Body)
		}
		var out []string
		for _, v := range decodeBody(t, resp)["value"].([]any) {
			u := v.(map[string]any)
			out = append(out, u["userPrincipalName"].(string)+" "+u["userType"].(string))
		}
		return out
	}
	q := "$select=userPrincipalName,userType&$filter=" + url.QueryEscape("userType eq 'Guest' and mail ne null")
	if got, want := names(q), []string{"riley_partner.example#EXT#@corp.example Guest"}; !reflect.DeepEqual(got, want) {
		t.Errorf("guests = %v, want %v", got, want)
	}
	q = "$select=userPrincipalName,userType&$filter=" + url.QueryEscape("userType eq 'Member'")
	if got, want := names(q), []string{"jane.kim@corp.example Member"}; !reflect.DeepEqual(got, want) {
		t.Errorf("members = %v, want %v", got, want)
	}
	// Like the other $select-only properties, userType is not in the default set.
	if _, has := decodeBody(t, callGraph(t, h, http.MethodGet, "/v1.0/me", tok, ""))["userType"]; has {
		t.Error("userType returned without $select")
	}
	resp := callGraph(t, h, http.MethodGet, "/v1.0/users/"+url.PathEscape("riley_partner.example#EXT#@corp.example"), tok, "")
	if resp.Status != http.StatusOK {
		t.Errorf("guest by UPN: %d %s", resp.Status, resp.Body)
	}
}

func TestOptionalClaimsValidation(t *testing.T) {
	idToken := func(entries string) string {
		return `{"clientId": "a", "optionalClaims": {"idToken": [` + entries + `]}}`
	}
	cases := map[string]struct{ app, wantErr string }{
		"unsupported name":         {idToken(`{"name": "ctry"}`), `unsupported optional claim "ctry"`},
		"names are case-sensitive": {idToken(`{"name": "ACCT"}`), `unsupported optional claim "ACCT"`},
		"groups":                   {idToken(`{"name": "groups"}`), `"groups" needs no opt-in`},
		"idp":                      {idToken(`{"name": "idp"}`), `"idp" needs no opt-in`},
		"no name":                  {idToken(`{"essential": true}`), "idToken[0]: name is required"},
		"duplicate":                {idToken(`{"name": "acct"}, {"name": "acct"}`), `duplicate optional claim "acct"`},
		"source":                   {idToken(`{"name": "upn", "source": "user"}`), "source must be null"},
		"additional properties": {idToken(`{"name": "acct", "additionalProperties": ["include_externally_authenticated_upn"]}`),
			"additionalProperties are not supported"},
		"access token": {`{"clientId": "a", "optionalClaims": {"accessToken": [{"name": "acct"}]}}`,
			"optionalClaims.accessToken is not supported"},
		"saml token": {`{"clientId": "a", "optionalClaims": {"saml2Token": [{"name": "acct"}]}}`,
			"optionalClaims.saml2Token is not supported"},
		"unknown field": {idToken(`{"name": "acct", "note": "x"}`), "unknown field"},
		"also a claims mapping": {`{"clientId": "a", "claims": [{"name": "upn", "source": "user.department"}],
			"optionalClaims": {"idToken": [{"name": "upn"}]}}`, `claim "upn" is in both claims and optionalClaims`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(appConfig(tc.app))); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestHomeTIDValidation(t *testing.T) {
	for home, wantErr := range map[string]string{
		tidA:         "homeTid must differ from the user's own tid",
		"not-a-guid": "homeTid must be a GUID",
	} {
		_, err := ParseConfig([]byte(`{"tenants": [{"tid": "` + tidA + `"}],
		  "users": [{"username": "u", "tid": "` + tidA + `", "homeTid": "` + home + `"}]}`))
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("homeTid %q: err = %v, want it to contain %q", home, err, wantErr)
		}
	}
}

// A runtime change to optional claims or to a guest is undone by Reset.
func TestResetRestoresOptionalClaimsAndGuests(t *testing.T) {
	h := New(mustConfig(t, optionalClaimsJSON))
	if err := h.AdminUpdateApp("both", App{}); err != nil {
		t.Fatal(err)
	}
	if err := h.AdminUpdateUser(tidA, "riley", User{Email: "riley@partner.example"}); err != nil {
		t.Fatal(err)
	}
	if id, _ := codeFlowTokens(t, h, tidA, "riley", "both", "openid profile"); id["acct"] != nil || id["idp"] != nil {
		t.Errorf("after the edits: acct = %v, idp = %v, want both absent", id["acct"], id["idp"])
	}
	h.AdminResetToSeed()
	if id, _ := codeFlowTokens(t, h, tidA, "riley", "both", "openid profile"); id["acct"] != 1.0 || id["idp"] == nil {
		t.Errorf("after reset: acct = %v, idp = %v", id["acct"], id["idp"])
	}
}
