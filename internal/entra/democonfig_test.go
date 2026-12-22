package entra

import (
	"os"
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
