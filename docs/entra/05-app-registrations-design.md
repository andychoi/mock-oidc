# Entra mode: app registrations

Entra mode accepts any `client_id` and secret on every flow, so a relying party needs no setup.
That permissiveness is also a gap: an integration test cannot check that a real Entra tenant
would reject the wrong redirect URI or the wrong client secret. App registrations close that gap
the way Entra does. A registration is created in the config file, the admin center page, or the
admin API. The redirect URIs and secrets it declares are then enforced on the authorize and token
endpoints, and its optional claims appear in its ID tokens.

This document covers the registration model, the enforcement rules, optional claims, the admin
center page, and the admin API. Sign-in and tokens are in [`00-design.md`](00-design.md). App-only tokens and the
Graph API are in [`02-graph-design.md`](02-graph-design.md).

## 1. Model

An entry in `apps[]` (`internal/entra/config.go`) is an app registration:

| Field | JSON | Meaning |
| --- | --- | --- |
| `ClientID` | `clientId` | The application (client) ID. Generated as a GUID when the admin center or the API creates an app with the field empty. Immutable afterwards. |
| `Name` | `name` | Display name. Defaults to the client ID. |
| `TID` | `tid` | The home tenant for a single-tenant app. Empty for a multitenant app, which applies to every tenant. |
| `SignInAudience` | `signInAudience` | `AzureADMyOrg` (single tenant, `tid` set) or `AzureADMultipleOrgs` (any tenant, `tid` empty). Derived from `tid` when empty, and cross-checked against it. |
| `ObjectID` | `objectId` | The application object's ID. Derived as `UUIDv5(appNamespace, "app:"+clientId)` when empty, like a user OID. |
| `RedirectURIs` | `redirectUris` | `{platform, uri}` entries. `platform` is `web`, `spa`, or `mobileAndDesktop`; an empty platform defaults to `web`. |
| `Secrets` | `secrets` | Client secrets: `{id, description, value, expires, createdOn}`. `id` is a GUID, `expires` and `createdOn` are RFC 3339. |
| `Roles` | `roles` | App roles, carried as the `roles` claim of app-only tokens (§8 of the Graph design). |
| `Claims` | `claims` | Claims mappings added to ID tokens (§7 of the org directory design). |
| `OptionalClaims` | `optionalClaims` | Optional claims added to ID tokens, in Entra's manifest shape (§3). |
| `CreatedOn` | `createdOn` | RFC 3339, stamped when the app is created at runtime. |

Redirect URI shapes follow Entra: `web` and `spa` URIs are https URLs, with `http` allowed on
`localhost`, `127.0.0.1`, and `::1` so e2e callbacks work; `mobileAndDesktop` URIs are loopback
http URLs or custom schemes such as `msal<id>://auth`. Duplicate URIs and duplicate client IDs
are rejected.

An app registration that declares nothing beyond `clientId` gets the tokens of an unregistered
client, except for the `roles` of app-only tokens and the ID token claims that `claims` and
`optionalClaims` add. Registration is opt-in per app, per field.

## 2. Enforcement

Two rules, both keyed to what the registration declares:

- **Redirect URIs** (`internal/entra/authorize.go`). When the request's `client_id` matches a
  registered app and that app lists at least one redirect URI, the request's `redirect_uri`
  must match one entry exactly. A mismatch returns `AADSTS50011` as a 400 error page, never an
  error redirect, because the browser must not be sent to a URI the app never registered. The
  check runs before the account picker and covers the POST sign-in path too.
- **Client secrets** (`internal/entra/token.go`, `appcreds.go`). When the tenant-scoped app
  lookup (`Config.App`) finds an app that has secrets, the token request must carry a matching
  `client_secret` form parameter or Basic auth password. A missing, wrong, or expired secret
  returns `invalid_client` 401 with `AADSTS7000215`. The check covers the authorization-code
  exchange and `client_credentials`.

Everything else stays permissive: an unregistered `client_id`, an app bound to another tenant,
and an app with no redirect URIs or no secrets all pass as before. Error bodies go through
`routing.ErrorResponse`, so they are lowercased like every other Entra-mode error.

Not enforced: the tenant binding itself. A single-tenant app's `signInAudience` is stored and
displayed, but authorize does not reject the app in another tenant. That is a deliberate
non-goal for this iteration.

## 3. Optional claims

`optionalClaims` is Entra's manifest property ([optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims)):

```json
{
  "clientId": "my-app",
  "optionalClaims": { "idToken": [{ "name": "acct" }, { "name": "upn" }] }
}
```

| Claim | Value in the ID token |
| --- | --- |
| `acct` | `0` for a member of the tenant, `1` for a guest |
| `upn` | The user principal name in the token's tenant (`User.PrincipalName`). Emitted only when `profile` was requested. |

An app without the entry, and an unregistered client, get no such claim. The sign-in does not fail.
This absence is the point: a relying party that forgot the setting sees locally what it would see
against Entra. An app with a `tid` applies the entries to that tenant's users only, as with `claims`.
Optional claims never appear in the access token. Its audience is Graph, and Entra builds an access
token from the manifest of the resource.

An entry has `name`, `source`, `essential`, and `additionalProperties`. `essential` is accepted and
changes nothing. `Config.normalize` refuses every entry the mock would not act on, at startup and on
an admin edit:

| Entry | Error (after `app <clientId>: `) |
| --- | --- |
| Anything in `accessToken` | `optionalClaims.accessToken is not supported; only idToken is` |
| Anything in `saml2Token` | `optionalClaims.saml2Token is not supported; only idToken is` |
| No `name` | `optionalClaims.idToken[0]: name is required` |
| `email`, `xms_edov`, `groups`, or another claim that Entra mode emits by itself | `optionalClaims.idToken[0]: optional claim "email" needs no opt-in: Entra mode emits it without optionalClaims` |
| Any other name. Names are case-sensitive. | `optionalClaims.idToken[0]: unsupported optional claim "ctry"; acct and upn are supported` |
| A `source` that is not null | `optionalClaims.idToken[0]: optional claim "upn": source must be null; directory extensions are not supported` |
| Any `additionalProperties` | `optionalClaims.idToken[0]: optional claim "upn": additionalProperties are not supported` |
| The same name twice | `duplicate optional claim "acct"` |
| A name that `claims` also maps | `claim "upn" is in both claims and optionalClaims` |

`accessToken` and `saml2Token` may be empty lists, so a manifest that has them loads. The admin API
returns these messages in lower case.

`claims` may map `acct` or `upn` while the app does not list that name as an optional claim. That
worked before optional claims existed, so the two names are not reserved.

### Differences from Microsoft's documentation

The behavior follows Microsoft's [optional claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)
and [ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).

| Area | Here | Microsoft |
| --- | --- | --- |
| JSON type of `acct` | A number | Documents the values `0` and `1`, not the JSON type (Unverified) |
| `upn` of a guest | The UPN in the inviting tenant, `local_home#EXT#@domain` | Documents that form for the additional property `include_externally_authenticated_upn`. Does not say what a guest's `upn` is without it (Unverified). |
| `email` | Emitted with the `email` scope. Refused as an optional claim. | Also available as an optional claim, and included by default for a guest |
| `xms_edov` | Emitted whenever the user sets `emailVerified`, with no opt-in. Refused as an optional claim, because the entry would change nothing. | An optional claim that needs the opt-in and an `email` claim |
| `amr`, `given_name`, `family_name` | Emitted when the user sets them. Refused as optional claims. | Optional claims in v2.0 tokens |
| Every other optional claim, directory extensions, `additionalProperties`, access tokens, SAML | Refused | Supported |

A relying party that needs `xms_edov` can therefore pass here with the setting missing. Check that
setting against the real registration.

## 4. Admin center page

`internal/adminui/static/portal/` holds a single-page replica of the Microsoft Entra admin
center's App registrations experience, served at `/admin/portal/`. It is dependency-free like
the rest of the admin UI, uses the same strict CSP, and renders through `textContent` only. The
shell (top bar, left menu, breadcrumb, gray command bar buttons) matches the real admin center;
nav entries that are not part of the mock are dimmed with a "Not part of the mock" tooltip, and
the wordmark carries a `mock` tag.

Pages:

- **App registrations list** (`#/apps`): All, Owned, and Deleted tabs, search by name or client
  ID, and the columns Display name, Application (client) ID, Directory (tenant) ID, and Created
  on. Deleted is always empty; this mock has no soft delete.
- **New registration** (`#/apps/new`): Name, Supported account types as the current portal's
  dropdown wording (single tenant per configured tenant, or Multiple Entra ID tenants; the
  personal-account options are disabled), and an optional redirect URI with a platform select.
  Register posts to the admin API and routes to the new app's Overview.
- **Overview**: the Essentials panel (Name, Application (client) ID, Directory (tenant) ID,
  Object ID, Supported account types, Status, Created on) with copy buttons on the GUIDs, an
  Endpoints dialog with this app's issuer and endpoint URLs, and Delete.
- **Authentication**: redirect URIs per platform with an Add a platform dialog, per-row
  removal, and a Save and Discard bar.
- **Certificates & secrets**: New client secret dialog (description, 6, 12, or 24 month
  expiry) that shows the value once with a copy button, and the secrets table.
- **App roles**: an editor for `roles[]` over the same Save and Discard bar.
- **Token configuration**: adds and removes the optional claims `acct` and `upn`, and edits
  `claims[]`, over the same bar.

Every page saves the whole registration, so a save on one page keeps the fields of the others.

Branding & properties, API permissions, Expose an API, Owners, and API usage appear in the
app menu but are dimmed.

## 5. Admin API and MCP

Routes under `/admin/api/`, same method and content-type gates as the rest of the admin API
(`internal/adminui/adminui.go`):

| Route | Effect |
| --- | --- |
| `POST entra/apps` | Registers an app. Returns the stored registration, not `{status: ok}`, because the caller needs the generated client ID and object ID. |
| `PUT entra/apps/{clientId}` | Replaces name, tid, signInAudience, redirectUris, roles, claims, and optionalClaims. A field that the body omits is cleared or returns to its default. `objectId` and `createdOn` keep their stored values when omitted. Secrets in the body are ignored and preserved. |
| `DELETE entra/apps/{clientId}` | Deletes the registration and its seed consents, and purges runtime consents. |
| `POST entra/apps/{clientId}/secrets` | Body `{description, expires}`. Returns the new secret with its one-time value. `expires` is `6m`, `12m`, `24m`, or an RFC 3339 timestamp. |
| `DELETE entra/apps/{clientId}/secrets/{secretId}` | Deletes one secret. |

The same operations are MCP tools at `/admin/mcp`: `entra_create_app`, `entra_update_app`,
`entra_delete_app`, `entra_add_app_secret`, and `entra_delete_app_secret`. `entra_add_app_secret`
returns the value so an agent can drive a full client-secret test setup.

An app in the snapshot carries `optionalClaims` with all three lists, `idToken`, `accessToken`, and
`saml2Token`. The object can be sent back in a `PUT`. To change one field, read the app from
`GET entra`, edit it, and send all of it. For example, this removes `acct` from the demo's `esm`
app:

```bash
BASE=https://oidc.dev.test
curl -s "$BASE/admin/api/entra" \
  | jq '.apps[] | select(.clientId == "esm") | .optionalClaims.idToken |= map(select(.name != "acct"))' \
  | curl -s -X PUT "$BASE/admin/api/entra/apps/esm" -H 'Content-Type: application/json' -d @-
curl -s -X POST "$BASE/admin/api/entra/reset"   # back to the config file
```

## 6. Deliberate divergences

- Secret values are stored in the clear and appear in the admin snapshot and the
  Certificates & secrets table (masked, with a reveal button). Real Entra shows a value exactly
  once. This mock keeps it because everything is in-memory dev state and a lost value should
  never block a flow.
- `POST entra/apps` returns the created object where tenants and users return `{status: ok}`.
- The Created on column shows the registration time of the in-memory object. Reset restores
  the config seed, whose apps carry no `createdOn`.

## 7. Seed

`entra-demo.json` registers `iam` with two redirect URIs (a `web` https callback and a `spa`
localhost callback) and names every app. No seed app carries secrets, so the demo
configuration keeps its permissive token behavior. Registering redirect URIs on `iam` means
authorize requests for that client ID now need a listed URI; use a different `client_id` for
flows that must accept any redirect URI.

`esm` is a multitenant app with the optional claims `acct` and `upn`. It registers no redirect URIs,
because its dev hosts vary and a registered URI turns on enforcement. The user `guest` in the Corp
tenant has Partner P as home tenant and a verified email, so only `acct`, `idp`, and the UPN form
separate it from a member.
