package adminui

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func optionalClaimNames(t *testing.T, app map[string]any) []string {
	t.Helper()
	names := []string{}
	for _, c := range app["optionalClaims"].(map[string]any)["idToken"].([]any) {
		names = append(names, c.(map[string]any)["name"].(string))
	}
	return names
}

// optionalClaims is a registration field like claims: create and update store
// it, and an update replaces it, so a body without it clears both.
func TestAPIEntraAppOptionalClaims(t *testing.T) {
	rt := newRouter(testEntra(t), nil, nil)
	call := func(method, target, b string) *http.Response { return do(t, rt, method, target, b) }
	stored := func() map[string]any {
		return findByKey(t, adminSnapshot(t, call)["apps"], "clientId", "esm")
	}
	const appPath = "/admin/api/entra/apps/esm"

	resp := call(http.MethodPost, "/admin/api/entra/apps",
		`{"clientId":"esm","optionalClaims":{"idToken":[{"name":"acct"},{"name":"upn","essential":true,
			"additionalProperties":["include_externally_authenticated_upn"]}]}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create: %d %s", resp.StatusCode, body(t, resp))
	}
	created := decodeBody(t, resp)
	if got := optionalClaimNames(t, created); !reflect.DeepEqual(got, []string{"acct", "upn"}) {
		t.Errorf("created optionalClaims = %v", got)
	}
	// The snapshot keeps the manifest shape, so its entry can be sent back.
	wantEntries := []any{
		map[string]any{"name": "acct", "source": nil, "essential": false, "additionalProperties": []any{}},
		map[string]any{"name": "upn", "source": nil, "essential": true,
			"additionalProperties": []any{"include_externally_authenticated_upn"}},
	}
	oc := stored()["optionalClaims"].(map[string]any)
	if got := oc["idToken"]; !reflect.DeepEqual(got, wantEntries) {
		t.Errorf("snapshot entries = %v, want %v", got, wantEntries)
	}
	if len(oc["accessToken"].([]any)) != 0 || len(oc["saml2Token"].([]any)) != 0 {
		t.Errorf("snapshot optionalClaims = %v", oc)
	}

	roundTrip, err := json.Marshal(stored())
	if err != nil {
		t.Fatal(err)
	}
	if resp = call(http.MethodPut, appPath, string(roundTrip)); resp.StatusCode != http.StatusOK {
		t.Fatalf("round trip: %d %s", resp.StatusCode, body(t, resp))
	}
	if got := stored()["optionalClaims"].(map[string]any)["idToken"]; !reflect.DeepEqual(got, wantEntries) {
		t.Errorf("after the round trip = %v", got)
	}

	resp = call(http.MethodPut, appPath, `{"optionalClaims":{"idToken":[{"name":"groups"}]}}`)
	if b := body(t, resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(b, "needs no opt-in") {
		t.Errorf("refused update: %d %s", resp.StatusCode, b)
	}
	if got := optionalClaimNames(t, stored()); !reflect.DeepEqual(got, []string{"acct", "upn"}) {
		t.Errorf("a refused update changed the app: %v", got)
	}

	if resp = call(http.MethodPut, appPath, `{"claims":[{"name":"dept","source":"user.department"}],
		"optionalClaims":{"idToken":[{"name":"acct"}]}}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("remove upn: %d %s", resp.StatusCode, body(t, resp))
	}
	if got := optionalClaimNames(t, stored()); !reflect.DeepEqual(got, []string{"acct"}) {
		t.Errorf("after removing upn = %v", got)
	}

	if resp = call(http.MethodPut, appPath, `{"name":"ESM"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("name-only update: %d %s", resp.StatusCode, body(t, resp))
	}
	app := stored()
	if got := optionalClaimNames(t, app); len(got) != 0 || len(app["claims"].([]any)) != 0 {
		t.Errorf("omitted fields: optionalClaims = %v, claims = %v; want both cleared", got, app["claims"])
	}
}

// The guest field round-trips through the admin API and shows up in a token.
func TestAPIEntraGuestUser(t *testing.T) {
	rt := newRouter(testEntra(t), nil, nil)
	call := func(method, target, b string) *http.Response { return do(t, rt, method, target, b) }
	const custTID = "22222222-2222-2222-2222-222222222222"
	const user = `{"username":"riley","tid":"` + corpTID + `","email":"riley@cust.test"`

	if resp := call(http.MethodPost, "/admin/api/entra/users", user+`,"homeTid":"`+custTID+`"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("create guest: %d %s", resp.StatusCode, body(t, resp))
	}
	if got := findByKey(t, adminSnapshot(t, call)["users"], "username", "riley")["homeTid"]; got != custTID {
		t.Errorf("homeTid = %v", got)
	}
	resp := call(http.MethodPut, "/admin/api/entra/users/"+corpTID+"/riley", user+`,"homeTid":"`+corpTID+`"}`)
	if b := body(t, resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(b, "hometid must differ") {
		t.Errorf("own tenant as home: %d %s", resp.StatusCode, b)
	}
	if resp := call(http.MethodPut, "/admin/api/entra/users/"+corpTID+"/riley", user+`}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("make member: %d %s", resp.StatusCode, body(t, resp))
	}
	if got := findByKey(t, adminSnapshot(t, call)["users"], "username", "riley")["homeTid"]; got != "" {
		t.Errorf("homeTid after the update = %v, want empty", got)
	}
}

func TestMCPOptionalClaimsAndGuest(t *testing.T) {
	rt := newRouter(testEntra(t), nil, nil)
	oc := map[string]any{"idToken": []any{map[string]any{"name": "acct"}}}
	res := callLegacy(t, rt, "entra_create_app", map[string]any{"app": map[string]any{"clientId": "esm", "optionalClaims": oc}})
	if res["isError"] != false {
		t.Fatalf("create app = %v", res)
	}
	res = callLegacy(t, rt, "entra_create_user", map[string]any{"user": map[string]any{
		"username": "riley", "tid": corpTID, "homeTid": "22222222-2222-2222-2222-222222222222"}})
	if res["isError"] != false {
		t.Fatalf("create guest = %v", res)
	}
	state := callLegacy(t, rt, "entra_get_state", nil)["structuredContent"].(map[string]any)
	if got := optionalClaimNames(t, findByKey(t, state["apps"], "clientId", "esm")); !reflect.DeepEqual(got, []string{"acct"}) {
		t.Errorf("optionalClaims = %v", got)
	}
	res = callLegacy(t, rt, "entra_update_app", map[string]any{"clientId": "esm", "app": map[string]any{"name": "ESM"}})
	if res["isError"] != false {
		t.Fatalf("update app = %v", res)
	}
	state = callLegacy(t, rt, "entra_get_state", nil)["structuredContent"].(map[string]any)
	if got := optionalClaimNames(t, findByKey(t, state["apps"], "clientId", "esm")); len(got) != 0 {
		t.Errorf("optionalClaims after an update without them = %v, want none", got)
	}
}
