package e2e

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

const entraTLSConfig = `{
  "interactiveLogin": true,
  "httpServer": {"type": "NettyWrapper", "ssl": {}},
  "entra": {
    "tenants": [{"tid": "` + tidCorp + `", "domains": ["corp.example"]}],
    "users": [{"username": "jane", "tid": "` + tidCorp + `"}]
  }
}`

// The listener serves TLS and plain HTTP on one port. On each origin, a
// relying party that follows Microsoft's signing-key check (replace
// {tenantid} in the key's issuer with the token's tid) gets the token's iss.
func TestEntraKeyIssuerMatchesTokenIssuerOnBothOrigins(t *testing.T) {
	_, httpsBase := startServer(t, entraTLSConfig)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	read := func(resp *http.Response, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, b)
		}
		return string(b)
	}
	for _, base := range []string{httpsBase, strings.Replace(httpsBase, "https://", "http://", 1)} {
		var tok struct {
			IDToken string `json:"id_token"`
		}
		body := read(client.Post(base+"/entra/_entra/mint-token", "application/x-www-form-urlencoded",
			strings.NewReader("tid="+tidCorp+"&username=jane&clientId=rp")))
		if err := json.Unmarshal([]byte(body), &tok); err != nil {
			t.Fatal(err)
		}
		claims := decodeClaims(t, tok.IDToken)
		if claims["iss"] != base+"/entra/"+tidCorp+"/v2.0" {
			t.Fatalf("%s: iss = %v", base, claims["iss"])
		}
		for _, seg := range []string{"common", "organizations", tidCorp} {
			var doc struct {
				Keys []struct{ Issuer string } `json:"keys"`
			}
			body = read(client.Get(base + "/entra/" + seg + "/discovery/v2.0/keys"))
			if err := json.Unmarshal([]byte(body), &doc); err != nil || len(doc.Keys) == 0 {
				t.Fatalf("%s keys: %v %s", seg, err, body)
			}
			for _, k := range doc.Keys {
				if templated := strings.Contains(k.Issuer, "{tenantid}"); templated != (seg != tidCorp) {
					t.Errorf("%s %s: key issuer %q, templated = %v", base, seg, k.Issuer, templated)
				}
				if got := strings.Replace(k.Issuer, "{tenantid}", claims["tid"].(string), 1); got != claims["iss"] {
					t.Errorf("%s %s: key issuer %q, token iss %v", base, seg, got, claims["iss"])
				}
			}
		}
	}
}

// naviktDefaultJWKS is the 6.0.2 document of the first deterministic key.
const naviktDefaultJWKS = `{
  "keys" : [ {
    "kty" : "RSA",
    "e" : "AQAB",
    "use" : "sig",
    "kid" : "default",
    "alg" : "RS256",
    "n" : "onZcB1ryWS1keTIcbgsLKJ1UBwL1Wbzse5P2HjkrNwbG3Jy2lefUEcTVJxN8bpLeW460Luz3ScZd3d9p8IoHjmhZ2cyO49E41aBRIlBRzWNpebK5xeC95rSKenYHpOPlLzPgybg2qxallzQUOcKCheiF0fsErlapaA9YmKwzP3DwvzYW4JqSrHhDGWPwUCcsR4dpetwKXP_9tRFso06ryr4um3qiq7giyZEyZVG3fHMplD-5e-2-RrzBiGFW_zvs-XVRGPIf9Y5YNjeQJRuS4vF82V8mNZxEZddtUY5plSz-vgX3GSvANLDH-LZJ76Zmx3a8dEZbI7VxgsBQAqcUlQ"
  } ]
}`

// The key issuer is Entra mode only: a navikt JWKS stays byte-identical, also
// on a server that has Entra mode on.
func TestNaviktJWKSUnchangedByEntraMode(t *testing.T) {
	for name, cfg := range map[string]string{"entra off": "", "entra on": entraConfig} {
		_, base := startServer(t, cfg)
		if _, _, body := do(t, http.MethodGet, base+"/default/jwks", "", nil); body != naviktDefaultJWKS {
			t.Errorf("%s: jwks\n%s", name, body)
		}
	}
}
