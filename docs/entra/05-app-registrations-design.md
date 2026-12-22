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
client: the default claims only. The exceptions are the `roles` of app-only tokens and the ID token
claims that `claims` and `optionalClaims` add. Registration is opt-in per app, per field.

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
  "optionalClaims": { "idToken": [
    { "name": "email" },
    { "name": "xms_edov" },
    { "name": "upn", "additionalProperties": ["include_externally_authenticated_upn"] }
  ] }
}
```

| Claim | Value in the ID token | Also needs |
| --- | --- | --- |
| `acct` | `0` for a member of the tenant, `1` for a guest | |
| `amr` | The user's `amr` | A configured `amr` |
| `email` | The user's `email`. The entry replaces the `email` scope. A guest's token has the claim without either. | A configured `email` |
| `family_name` | The user's `surname` | The `profile` scope and a configured `surname` |
| `given_name` | The user's `givenName` | The `profile` scope and a configured `givenName` |
| `upn` | A member's user principal name (`User.PrincipalName`). A guest's value is below. | The `profile` scope |
| `xms_edov` | The user's `emailVerified` | An `email` claim in the same token, and a configured `emailVerified` |

A user without `emailVerified` gets no `xms_edov`. Microsoft does not say what a token looks like when
the state is unknown (Unverified).

`upn` accepts one of two `additionalProperties`. They change the claim for guests only:

| `additionalProperties` | `upn` of the guest `riley@partner.example` in `corp.example` |
| --- | --- |
| `include_externally_authenticated_upn` | `riley_partner.example#EXT#@corp.example`, or the configured `upn` |
| `include_externally_authenticated_upn_without_hash` | `riley_partner.example_EXT_@corp.example`: the same value with each `#` replaced by `_` |
| none | `riley@partner.example`, the same value as `preferred_username`. A guest without an `email` has no known home address and gets the `#EXT#` form here too. |

An app without the entry, and an unregistered client, do not get the claim, except for `email` as
above. The sign-in does not fail. This absence is the point: a relying party that forgot the setting
sees locally what it would see against Entra. An app with a `tid` applies the entries to that
tenant's users only, as with `claims`. Optional claims never appear in the access token. Its
audience is Graph, and Entra builds an access token from the manifest of the resource.

An entry has `name`, `source`, `essential`, and `additionalProperties`. `essential` is accepted and
changes nothing. `Config.normalize` refuses every entry the mock would not act on, at startup and on
an admin edit:

| Entry | Error (after `app <clientId>: `) |
| --- | --- |
| Anything in `accessToken` | `optionalClaims.accessToken is not supported; only idToken is` |
| Anything in `saml2Token` | `optionalClaims.saml2Token is not supported; only idToken is` |
| No `name` | `optionalClaims.idToken[0]: name is required` |
| `groups`, `idp`, or another claim that Entra mode emits by itself | `optionalClaims.idToken[0]: optional claim "groups" needs no opt-in: Entra mode emits it without optionalClaims` |
| Any other name. Names are case-sensitive. | `optionalClaims.idToken[0]: unsupported optional claim "ctry"; the supported ones are acct, amr, email, family_name, given_name, upn, xms_edov` |
| A `source` that is not null | `optionalClaims.idToken[0]: optional claim "upn": source must be null; directory extensions are not supported` |
| `additionalProperties` on a claim other than `upn` | `optionalClaims.idToken[0]: optional claim "email": additionalProperties are not supported` |
| Another property on `upn` | `optionalClaims.idToken[0]: optional claim "upn": unsupported additional property "emit_as_roles"` |
| Both `upn` properties | `optionalClaims.idToken[0]: optional claim "upn": use one of include_externally_authenticated_upn and include_externally_authenticated_upn_without_hash, not both` |
| The same name twice | `duplicate optional claim "acct"` |
| A name that `claims` also maps | `claim "upn" is in both claims and optionalClaims` |

`accessToken` and `saml2Token` may be empty lists, so a manifest that has them loads. The admin API
returns these messages in lower case.

`claims` may map `acct` or `upn` while the app does not list that name as an optional claim. That
worked before optional claims existed, so the two names are not reserved. The other five names are.

### Differences from Microsoft's documentation

The behavior follows Microsoft's [optional claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)
and [ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
(checked 2026-12-22). These differences and open points remain:

| Area | Here | Microsoft |
| --- | --- | --- |
| JSON type of `acct` | A number | Documents the values `0` and `1`, not the JSON type (Unverified) |
| `upn` of a guest without an additional property | The home address | Says only that the claim is "changed in the token if the user is a guest in the tenant" (Unverified) |
| Both `upn` properties in one entry | Refused | Does not say which one wins (Unverified) |
| `xms_edov` of an unknown state | Absent | Not documented (Unverified) |
| `groups`, `wids` | Emitted when the user has groups or `wids`, with no app setting | Need `groupMembershipClaims` in the app manifest |
| Every other optional claim, other `additionalProperties`, directory extensions, access tokens, SAML | Refused | Supported |

A relying party that needs `groups` or `wids` can therefore pass here with the setting missing. Check
`groupMembershipClaims` in the real registration.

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
- **Token configuration**: adds and removes the seven optional claims, selects the form of a guest's
  `upn`, and edits `claims[]`, over the same bar.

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

`entra-demo.json` registers and names four apps: `iam-sync`, `iam`, `mfa-demo`, and `esm`. No seed app
carries secrets, so the demo configuration keeps its permissive token behavior. `iam` has two redirect
URIs (a `web` https callback and a `spa` localhost callback), so authorize requests for that client ID
need a listed URI. Use a different `client_id` for flows that must accept any redirect URI.

`iam` asks for `given_name`, `family_name`, `email`, `amr`, and `xms_edov`. The Org Chart user `ceo`
has a value for each. `iam` belongs to the Org Chart tenant, so a Corp user gets none of them
through it.

`mfa-demo` is a Corp app that asks for `amr` only. It exists to show the `amr` of the Corp users
`passkey` and `jane`.

`esm` is a multitenant app with the optional claims `acct`, `upn`, `email`, and `xms_edov`. It
registers no redirect URIs, because its dev hosts vary and a registered URI turns on enforcement.
The user `guest` in the Corp tenant has Partner P as home tenant and a verified email, so only
`acct` and `idp` tell it from a member. `esm` sets no `upn` property, so the guest's `upn` is the
home address.
