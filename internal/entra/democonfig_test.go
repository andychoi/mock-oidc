package entra

import (
	"os"
	"reflect"
	"testing"
)

// The shipped demo config must parse and validate.
func TestEntraDemoConfigParses(t *testing.T) {
	data, err := os.ReadFile("../../entra-demo.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("entra-demo.json: %v", err)
	}
	if !c.GraphOn() || !c.AppOnlyOn() {
		t.Errorf("demo config should showcase Graph: graph=%v appOnly=%v", c.GraphOn(), c.AppOnlyOn())
	}
	if u := c.User("11111111-1111-1111-1111-111111111111", "leo"); u == nil || u.Manager != "jane" {
		t.Errorf("manager chain missing: %+v", u)
	}
	if u := c.User("33333333-3333-3333-3333-333333333333", "disabled"); u == nil || u.Enabled() {
		t.Errorf("disabled demo user: %+v", u)
	}
	if got := len(c.GroupsIn("11111111-1111-1111-1111-111111111111")); got != 3 {
		t.Errorf("corp groups = %d, want 3 including the memberless one", got)
	}

	// The esm app stays free of enforcement, and tells a guest from a member.
	esm := c.AppByID("esm")
	if esm == nil || esm.SignInAudience != AudienceMultiOrgs || len(esm.RedirectURIs) != 0 || len(esm.Secrets) != 0 {
		t.Fatalf("esm app = %+v", esm)
	}
	h := New(c)
	id, _ := codeFlowTokens(t, h, "11111111-1111-1111-1111-111111111111", "guest", "esm", "openid profile email")
	if id["upn"] != "riley@partner-p.demo.local" {
		t.Errorf("guest upn = %v, want the home address: esm does not ask for the external form", id["upn"])
	}
	withExternalUPN := *esm
	withExternalUPN.OptionalClaims.IDToken = []OptionalClaim{{Name: "acct"}, {Name: "email"}, {Name: "xms_edov"},
		{Name: "upn", AdditionalProperties: []string{"include_externally_authenticated_upn"}}}
	if err := h.AdminUpdateApp("esm", withExternalUPN); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]map[string]any{
		"jane": {"acct": 0.0, "upn": "jane@corp.demo.local", "idp": nil},
		"guest": {"acct": 1.0, "upn": "riley_partner-p.demo.local#EXT#@corp.demo.local",
			"idp": "http://mock.test/entra/33333333-3333-3333-3333-333333333333/v2.0", "xms_edov": true},
	} {
		id, _ := codeFlowTokens(t, h, "11111111-1111-1111-1111-111111111111", user, "esm", "openid profile email")
		for claim, v := range want {
			if id[claim] != v {
				t.Errorf("%s %s = %v, want %v", user, claim, id[claim], v)
			}
		}
	}
	const corp, dealers = "11111111-1111-1111-1111-111111111111", "55555555-5555-5555-5555-555555555555"
	for _, tc := range []struct {
		tid, user, client    string
		verified, department any
	}{
		{corp, "leo", "achat2", true, "Platform"},
		{corp, "mina", "achat2", true, "Service Desk"},
		{dealers, "dealer-ca001", "achat2-dealers", true, "CA001"},
		{dealers, "dealer-multi", "achat2-dealers", true, "CA001,CA002"},
		{dealers, "dealer-no-code", "achat2-dealers", true, nil},
		{dealers, "dealer-unverified", "achat2-dealers", false, "AZ001"},
	} {
		id, _ := codeFlowTokens(t, h, tc.tid, tc.user, tc.client, "openid profile email")
		if id["email"] == nil || id["xms_edov"] != tc.verified || id["department"] != tc.department {
			t.Errorf("%s: email %v, xms_edov %v, department %v, want %v and %v", tc.user,
				id["email"], id["xms_edov"], id["department"], tc.verified, tc.department)
		}
	}
	if id, _ := codeFlowTokens(t, h, corp, "nora", "achat2", "openid profile email"); !reflect.DeepEqual(id["roles"], []any{"achat2.admin"}) {
		t.Errorf("nora: roles %v, want achat2.admin", id["roles"])
	}
	// iam shows every claim it asks for on the CEO, and mfa-demo shows the
	// passkey user's amr, which esm does not ask for.
	mint := func(tid, username, clientID string) map[string]any {
		tok, err := h.AdminMintToken("http://mock.test", MintInput{TID: tid, Username: username, ClientID: clientID})
		if err != nil {
			t.Fatal(err)
		}
		return jwtClaims(t, tok.IDToken)
	}
	ceo := mint("44444444-4444-4444-4444-444444444444", "ceo", "iam")
	for claim, v := range map[string]any{"given_name": "Chris", "family_name": "Ahn", "email": "ceo@org.demo.local",
		"xms_edov": true, "amr": []any{"pwd", "mfa"}, "org_code": "DEPT000"} {
		if !reflect.DeepEqual(ceo[claim], v) {
			t.Errorf("ceo %s = %v, want %v", claim, ceo[claim], v)
		}
	}
	for clientID, want := range map[string]any{"mfa-demo": []any{"fido", "mfa"}, "esm": nil} {
		if got := mint("11111111-1111-1111-1111-111111111111", "passkey", clientID)["amr"]; !reflect.DeepEqual(got, want) {
			t.Errorf("passkey amr for %s = %v, want %v", clientID, got, want)
		}
	}
	// A login_hint must keep naming one account on organizations.
	names := map[string]string{}
	for _, u := range c.UsersIn("") {
		for _, name := range []string{u.Username, u.Email} {
			if prev := names[name]; name != "" && prev != "" {
				t.Errorf("%q names both %s and %s", name, prev, u.Username)
			}
			names[name] = u.Username
		}
	}
}
