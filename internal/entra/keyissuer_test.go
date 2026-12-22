package entra

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Every published key names the templated issuer of the origin it was read
// from, on tenant paths too.
func TestJWKSKeysNameTheIssuerTemplate(t *testing.T) {
	h := New(mustConfig(t, unitConfig))
	h.keys.Rotate()
	for _, origin := range []string{"http://mock.test", "https://oidc.test"} {
		for _, seg := range []string{ScopeCommon, ScopeOrganizations, tidA} {
			var doc struct {
				Keys []struct{ Issuer string } `json:"keys"`
			}
			resp := serve(h, http.MethodGet, origin+"/entra/"+seg+"/discovery/v2.0/keys", "")
			if err := json.Unmarshal([]byte(resp.Body), &doc); err != nil || len(doc.Keys) != 2 {
				t.Fatalf("%s %s: %v %s", origin, seg, err, resp.Body)
			}
			for _, k := range doc.Keys {
				if want := origin + "/entra/{tenantid}/v2.0"; k.Issuer != want {
					t.Errorf("%s %s: issuer = %q, want %q", origin, seg, k.Issuer, want)
				}
			}
		}
	}
}
