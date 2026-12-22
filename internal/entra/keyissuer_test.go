package entra

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Every published key names the issuer of the path and origin it was read
// from: the template on common and organizations, the tenant's own on a tenant
// path.
func TestJWKSKeysNameTheirIssuer(t *testing.T) {
	h := New(mustConfig(t, unitConfig))
	h.keys.Rotate()
	for _, origin := range []string{"http://mock.test", "https://oidc.test"} {
		for seg, issuerTID := range map[string]string{ScopeCommon: "{tenantid}", ScopeOrganizations: "{tenantid}", tidA: tidA} {
			var doc struct {
				Keys []struct{ Issuer string } `json:"keys"`
			}
			resp := serve(h, http.MethodGet, origin+"/entra/"+seg+"/discovery/v2.0/keys", "")
			if err := json.Unmarshal([]byte(resp.Body), &doc); err != nil || len(doc.Keys) != 2 {
				t.Fatalf("%s %s: %v %s", origin, seg, err, resp.Body)
			}
			for _, k := range doc.Keys {
				if want := origin + "/entra/" + issuerTID + "/v2.0"; k.Issuer != want {
					t.Errorf("%s %s: issuer = %q, want %q", origin, seg, k.Issuer, want)
				}
			}
		}
	}
}
