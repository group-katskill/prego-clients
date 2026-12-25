# Prego client protocol

Version 1.15.2. This is the public contract between a client and the Prego STS. Use it to write your own
client. A change that breaks this contract is a MAJOR version change for the registry and for the clients.

## Stability

From prego-clients 1.0.0, this document is stable within its major version 1. A change that breaks a client
written to it (a removed or renamed route, field, header, parameter or error code, or a changed meaning) needs
version 2.0.0. A 1.x version can add routes, fields, headers, parameters, error codes and sections; a client
ignores what it does not know. A section marked "preview" can still change in a 1.x minor version.

## Words

- **Subject token**: what the client brings to the STS. A SPIFFE JWT-SVID, an OIDC ID token, or an API key.
- **STS**: Security Token Service. The endpoint that exchanges a subject token for a registry token.
- **Registry token**: what the STS returns by default. A short-lived JWT signed by Prego. Send it on every
  registry request. Its lifetime is in `expires_in`: 15 minutes by default, and from registry 1.2.0 set per
  grant (section 2.1).
- **Admin token**: what the STS returns when the request asks for the `prego-admin` audience. A short-lived
  (15 min) JWT with admin scopes. Machines send it to the admin API. See section 4.
- **Tenant**: one organization. Identified by its slug, for example `acme`.
- **Edge code**: 4 characters, fixed per tenant, for example `k7mq`. The characters are `a` to `z` and `2` to
  `9`, without `i`, `l`, `0` and `1`, lower case only. It is not a secret and it does not name the caller (the
  subject token does). The console shows it. Registry token URLs carry it (sections 1 and 7).
- **Audience**: who a token is for. Subject tokens for Prego use `prego.k8skill.com`.
- **Device login**: `prego login`. A person approves a short code in the console with their own sign-in, and
  the client gets a device session (section 11). From registry 1.5.0.
- **Device session**: what a device login gives. It has a **refresh token** (opaque, kept only in secure
  storage, a new one on every use) that the client trades for registry tokens. It ends after 7 days without
  use, after 30 days in all, or when it is revoked.
- **User code**: the code that the person confirms in the console, 8 characters in two groups (`ABCD-EFGH`).

## 1. STS request

```
POST https://api.prego.k8skill.com/v1/sts/token/e/<edge code>
Content-Type: application/x-www-form-urlencoded
```

The control host is `api.prego.k8skill.com` (ADR-0054). sts.prego.k8skill.com is an alias and keeps working:
a request on either name gets the same answer. The OCI token realm in the registry's challenge (section 7) is on
the api name from registry 1.27.1 (an older registry gives it on the sts name); use it as it is.

A JSON body with the same fields is also accepted.

The path must be exactly `/v1/sts/token/e/<edge code>`: no `/` at the end, no upper case, no `%` escapes.
Other paths under `/v1/sts/token/` get `404`. Clients check the code with `^[a-hjkmnop-z2-9]{4}$` before they
send. A JWT without a `tenant` field uses the tenant of the edge code. The principal create answer of the
admin API has `edge_code` and `token_url` (this full URL), and the tenant object has `edge_code`. There is no
lookup without a credential.

Refusals for the token URL, all `400 invalid_request`:

| Request | `error_description` |
| --- | --- |
| Registry token on `POST /v1/sts/token` (no edge code), or on the old `/v1/sts/token/t/<tenant>` | `this client uses an old token URL; update prego-clients to 0.6.0 or later, which uses /v1/sts/token/e/<edge code> (the console shows your tenant's edge code)` |
| An edge code that no tenant has | `unknown token URL; ` and the text above |

Clients before 0.6.0 use the URL without the edge code. Upgrade them.

| Field | Required | Value |
| --- | --- | --- |
| `grant_type` | yes | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | yes | the JWT or the API key |
| `subject_token_type` | yes | `urn:ietf:params:oauth:token-type:jwt` (SVID or OIDC) or `urn:k8skill:prego:token-type:api-key` |
| `tenant` | yes for JWTs | tenant slug, for example `acme`. Ignored for API keys (the key implies the tenant). |
| `audience` | no | Absent: a registry token. `prego-admin`: an admin token (section 4). Any other value: `invalid_target`. |
| `scope` | with `audience=prego-admin` | Space-separated admin scopes, for example `admin:read grants:write`. |
| `resource` | no | From registry 1.2.0. The registry base URL that the token is for: `https://<host>/t/<tenant>/<namespace>/`, for example `https://cargo.prego.k8skill.com/t/acme/default/` or `https://go.prego.k8skill.com/t/acme/default`. The STS then gives the lifetime of the grants for that tenant, namespace and package type (section 2.1). A value the STS cannot parse: `invalid_target`. An older STS ignores the field. |

Subject tokens that are JWTs must have `prego.k8skill.com` in `aud`, an `exp` claim, and a lifetime of at
most 3600 s. The maximum token size is 8 KiB.

## 2. STS response

Success, status `200`:

```json
{
  "access_token": "<registry token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900
}
```

`expires_in` is the token lifetime in seconds. Use it, not the `exp` claim (section 6).

Errors (RFC 6749 style), status `400` or `401`:

```json
{ "error": "invalid_grant", "error_description": "subject token not accepted" }
```

| `error` | Status | Meaning |
| --- | --- | --- |
| `invalid_request` | 400 | A field is missing or bad. |
| `unsupported_grant_type` | 400 | `grant_type` is not token exchange. |
| `invalid_grant` | 400 or 401 | The STS does not accept this subject token for this tenant. The STS gives the same error for all causes. |
| `invalid_target` | 400 | `audience` is not `prego-admin`, or the STS cannot parse `resource`. |
| `invalid_scope` | 400 | The principal holds none of the requested admin scopes. |
| `rate_limited` | 429 | Too many requests. The response has `Retry-After` (section 2.2). |

### 2.1 Token lifetime (registry 1.2.0)

Each grant has a token lifetime in whole minutes. The STS gives a token the **shortest** lifetime of the
grants it can be used with:

- With `resource`: the principal's grants (own and cross-tenant) for that tenant, namespace and package type
  (or `any`).
- Without `resource`: all the principal's grants. This is always correct, but it can be shorter than needed.
- No grant in scope (for example a principal with admin scopes only): 15 minutes.
- Admin tokens: always 15 minutes.

The tenant's plan sets the range (registry 1.16.0):

| Plan | Lifetime per grant | Default |
| --- | --- | --- |
| Trial | fixed 15 min | 15 min |
| Consumer | fixed 15 min | 15 min |
| Indie | 15 to 30 min | 15 min |
| Org | 15 to 30 min | 15 min |
| Publisher | 15 to 30 min | 15 min |

The registry also checks the token age on each request. If a grant matches the request but the token is
older than that grant's lifetime (plus 5 s), the registry answers `401` "token older than this grant allows;
get a new token", with the auth challenge of the host. Get a new token and send the request again. This
makes a shorter lifetime apply to tokens that were issued before the change.

### 2.2 Rate limits (registry 1.2.0)

- A refused or unauthenticated exchange counts against the caller's IP address (60 per minute).
- A successful exchange counts against the budget of the principal's home tenant (per minute, by plan), not
  against the IP address. Many CI jobs behind one NAT address are limited only by their tenant's budget.
- Over a limit: `429 rate_limited` with `Retry-After` (seconds).

The OCI realm (section 7) and the Go host follow the same rule.

## 3. Using the registry token

Send the registry token in the `Authorization` header of each registry request. The registry accepts
`Bearer <token>` and the raw token (Cargo sends the token as it is).

The registry token is a JWT. A client must not use its claims for any trust decision. Use `expires_in` for
the expiry (section 6).

Registry endpoints accept **only** registry tokens. They refuse API keys, JWT-SVIDs, OIDC ID tokens and admin
tokens with `401`.

## 4. Admin token (machines to the admin API)

A machine, for example a CI job or an OpenTofu or Ansible run, can manage objects in its own tenant through the
admin API (`https://api.prego.k8skill.com/v1/admin/...`). It uses an admin token from the STS. It needs no stored
secret: it uses the same subject token as for registry access.

A human admin or owner of the tenant first gives the principal **admin scopes** in the Prego console. A machine
can never set admin scopes.

### 4.1 Request

`POST /v1/sts/token` (the URL without the edge code; `/v1/sts/token/e/<edge code>` also works), with the
fields of section 1 and two more:

```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<CI ID token, JWT-SVID or API key>
subject_token_type=urn:ietf:params:oauth:token-type:jwt
tenant=acme
audience=prego-admin
scope=admin:read grants:write
```

The issued scope is the requested scope that the principal also holds. If the principal holds none of them, the
STS returns `invalid_scope`. The response is the same as section 2, plus a `scope` field with the issued scope:

```json
{
  "access_token": "<admin token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "admin:read grants:write"
}
```

The admin token is a JWT with `aud` = `prego-admin` and a `scope` claim. It is valid for 15 minutes and cannot
be refreshed. Exchange again when you need a new one.

### 4.2 Scopes

| Scope | Allows |
| --- | --- |
| `admin:read` | Every admin `GET` in the principal's own tenant, including the audit log. |
| `namespaces:write` | Create a namespace. |
| `trust_configs:write` | Create, delete and test trust configs. |
| `principals:write` | Create, change, revoke and delete principals, including API key principals. |
| `grants:write` | Create and delete grants. |
| `vars:write` | Push Release Variable sets and move their `current` pointer (registry 1.8.0). |

There is no wildcard scope. `grants:write` is powerful: a job with it can grant itself `publish`.

Which principals can hold admin scopes:

- `oidc` and `spiffe` principals: any scope.
- `api_key` principals: `admin:read` only.
- A write scope on a GitLab or GitHub OIDC principal needs a protected-ref pin in `claims_match`: GitLab
  `ref_protected: "true"` or an `environment` pin; GitHub an exact `ref` or an `environment` pin.

### 4.3 Using the admin token

Send `Authorization: Bearer <admin token>` to the admin API. The admin API checks on every request:

- The token is valid, has `aud` = `prego-admin`, and the principal is not revoked.
- The scope of the route is in the token's scope **and** in the principal's current admin scopes. If a human
  removes a scope, the change takes effect in about 60 seconds, also for live tokens.
- The `{tenant}` in the URL is the principal's own tenant. Any other tenant returns `404`.

Requests that an admin token can never make (`403`, whatever the scopes):

- `/v1/admin/me` and `POST /v1/admin/tenants`.
- Members, invites and owners; plan changes; deleting a namespace.
- Setting or changing admin scopes on any principal.
- Changing, revoking or deleting a principal that has admin scopes.
- Changing or deleting the trust config that the caller's own principal uses.

Each machine admin call is in the tenant's audit log, with the principal and the token ID.

The admin API refuses registry tokens, and the registry refuses admin tokens.

## 5. Identity sources

A client finds one subject token on the machine. `cargo-credential-prego` checks these sources in this order
and uses the first one that is present. `--source <name>` (or `PREGO_SOURCE`) selects one source only.

| Order | Name | Present when | How to get the token | `subject_token_type` |
| --- | --- | --- | --- | --- |
| 1 | `spiffe` | `SPIFFE_ENDPOINT_SOCKET` is set | Fetch a JWT-SVID for the audience from the SPIFFE Workload API. | `jwt` |
| 2 | `svid-file` | `PREGO_SVID_FILE` is set | Read the JWT from the file (spiffe-helper style setups). | `jwt` |
| 3 | `gitlab` | `PREGO_ID_TOKEN` is set | Use the value. GitLab CI makes it from `id_tokens` with `aud: prego.k8skill.com`. | `jwt` |
| 4 | `github` | `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` are set | `GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=prego.k8skill.com` with header `Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN`. Read `.value` from the JSON body. The workflow needs `permissions: id-token: write`. | `jwt` |
| 5 | `token-file` | `PREGO_TOKEN_FILE` is set | Read an OIDC JWT from the file (Kubernetes projected service account tokens, AWS/GCP workload identity files). | `jwt` |
| 6 | `api-key` | `PREGO_API_KEY` is set | Use the value. It starts with `prk_`. | `api-key` |
| 7 | `device` | No source above is present, and secure storage holds a device session for the tenant and STS | A session refresh (section 11.3). It is not a subject token: the client gets the registry token directly. | none |

The SPIFFE sources (`spiffe`, from `SPIFFE_ENDPOINT_SOCKET`, and `svid-file`, from `PREGO_SVID_FILE`) need
the Org or Publisher plan (or a Trial). Indie and Consumer do not have SPIFFE machine identity. OIDC sources
and API keys work on every plan.

`jwt` means `urn:ietf:params:oauth:token-type:jwt`. `api-key` means `urn:k8skill:prego:token-type:api-key`.

The audience is `prego.k8skill.com` unless the user sets another one (`--audience` or `PREGO_AUDIENCE`).

## 6. Client behavior

`cargo-credential-prego` does these things. Other clients should do the same.

- Timeout of 30 s for each HTTP request, and 10 s to open the connection. The registry can wait up to about 14.5 s
  for a busy database before it answers (registry 1.44.1), so a shorter timeout gives up too early.
- Retry 2 times on network errors and on `5xx`, after 250 ms and then 1 s. After a `503` with `Retry-After` (a busy
  database, code `d1_busy`), wait for `Retry-After` (at most 30 s) in place of these times. No retry on `4xx`.
- Do not follow HTTP redirects. A redirect could send the subject token to another host.
- Send subject tokens only over `https`. Plain `http` only to `localhost`, `127.0.0.1` or `[::1]`, for
  local tests.
- Always check TLS certificates. Do not give an option to turn the checks off. To support on-prem TLS
  proxies, accept an extra PEM CA bundle (`PREGO_CA_FILE`) in addition to the built-in roots.
- Fail closed in auto mode. If the first present source fails, return its error and stop. Do not try the
  next source. The error names the source and tells the user to choose another one with
  `--source <name>`.
- Compute the expiry from `expires_in` and the local time of the request: `expiry = request time +
  expires_in`. Do not use the `exp` claim, so a wrong local clock does not matter. If `expires_in` is
  missing, use `exp - iat` from the token. If both are there, use the shorter one.
- The cache margin is `min(60 s, lifetime / 4)`. A cache gives out a token only until `expiry - margin`.
  The rule works for any lifetime, also one shorter than a grant can set: for a 1-minute token the margin
  is 15 s.
- Send `resource` for the registry URL that the token is for. If the STS answers `400 invalid_target`, ask
  one more time without `resource`. Do not loop.
- On `429`, wait for `Retry-After` (at most 60 s) plus a small random time, and try again at most two times.
  Then fail with a message about the tenant's budget.
- Get a new token when the registry answers `401`, then send the request again one time.
- Keep no token cache in the client, except the private file cache of `prego go-auth` (section 9.1) and the
  registry tokens of a device session in secure storage (section 11.3). Cargo
  caches the token with the expiry hint below.
- On `invalid_grant`, tell the user: "Prego refused this identity for tenant <slug>. Check the trust config
  and principal in the console."
- Never print, log or write to disk a subject token or a registry token.
- For Cargo: return the token with `cache = expires` at `expiry - margin`, and
  `operation_independent = true`. A token with no time left after the margin gets `cache = never`. Return `operation-not-supported` for `login` and `logout`.

## 7. OCI registries (Docker token flow)

The OCI registry is `oci.prego.k8skill.com`. Image names are `oci.prego.k8skill.com/<tenant>/<namespace>/<repo>`.
The registry uses the Docker token flow:

1. A request without a registry token gets `401` with
   `WWW-Authenticate: Bearer realm="https://api.prego.k8skill.com/v1/oci/token/e/<edge code>",service="oci.prego.k8skill.com",scope="..."`.
   Use the realm from the challenge of a repository path (for example `GET /v2/<name>/tags/list`) as it is.
   Its code is the code of the repository's tenant, which can be another tenant than the caller's. The
   challenge of `GET /v2/` names no repository and has the realm without a code. Do not make the realm URL yourself: the realm without the edge
   code refuses requests with a scope (`400 invalid_request`, "this token URL does not issue repository
   tokens"). It serves only the `docker login` check without a scope.
2. The client calls the realm, `GET https://api.prego.k8skill.com/v1/oci/token/e/<edge code>?service=...&scope=...`, with HTTP
   Basic auth. `POST` with the form fields `grant_type=password`, `username`, `password`, `service` and `scope`
   is also accepted.
   - **username**: the tenant slug of the caller's principal. It is not used for API keys.
   - **password**: a subject token from section 5 (API key, JWT-SVID or OIDC ID token). The realm finds the
     type itself.
3. The realm does the exchange of section 1 and returns
   `200 {"token": "<registry token>", "access_token": "<same>", "expires_in": 900, "issued_at": "<RFC 3339>"}`.
   `expires_in` is the lifetime of section 2.1 for the grants that match the scopes. A missing
   `expires_in` means 60 s, and less than 60 s counts as 60 s (the distribution token spec).
   It never returns a `refresh_token`. Any failure is `401` with the same message.
4. The client sends `Authorization: Bearer <registry token>` to the registry.

Token reuse and pacing. The realm accepts at most 60 requests per minute from one IP address, and answers
`429 TOOMANYREQUESTS` above that. A client that pushes or pulls many blobs must:

- Keep one registry token for each set of scopes, and use it again until `expiry - margin` (section 6). Do
  not get a token for each request.
- Get a new token only when the kept one is near its expiry, or when the registry answers `401`.
- Send at most 60 realm requests in any 60 s window. Wait before the next request if needed.

`prego` does this (`prego-auth`, `oci::RealmTokens`).

A Docker credential helper (`docker-credential-prego`) gives Docker the subject token. It does not call the
STS itself:

- `get` reads a server URL on stdin. If its host is a Prego OCI host, it answers
  `{"ServerURL": "<as given>", "Username": "<tenant>", "Secret": "<subject token>"}`. With a device session
  (section 11), the Secret is a registry token from the session; the realm accepts it as the Basic password.
  It always comes from the session (the poll or a refresh), never from the realm: the realm marks its own
  tokens and never accepts them as a password again. The realm token ends no later than the Secret, and Docker
  keeps the Secret for the whole command, so the helper gives a stored token only while at least half of its
  lifetime is left; else it refreshes the session.
  The session refresh token never goes to Docker, and the Username is never `<token>` (Docker would then send
  the Secret as an OAuth refresh token). The Prego OCI hosts are
  `oci.prego.k8skill.com`, plus the hosts in `oci_hosts` (section 8) and in `PREGO_OCI_HOSTS`
  (comma-separated). A host compares equal after the scheme, the path and port 443 are removed, without case.
- For any other host, `get` reads no identity source. It writes `credentials not found in native keychain`
  on stdout and exits 1, so Docker uses its other credentials.
- `store` and `erase` do nothing and exit 0. The helper keeps no secret of its own (a device session is kept
  by `prego login`, section 11.4).
- `list` answers `{"https://<host>": "<tenant>"}` for each Prego OCI host, or `{}` if no tenant is set.
- An error is one line on stdout, with exit code 1. It never holds a token.

Chunked uploads. The registry accepts at most 95 MiB in one request. A client that pushes a larger blob sends it
in parts (`prego oci push` does this):

1. `HEAD /v2/<name>/blobs/<digest>`. `200` means that the repository has the blob. Send nothing.
2. Optional: `POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<repo>` with a repository of the same tenant.
   `201` means mounted. `202` is a normal upload session: go on with step 4.
3. `POST /v2/<name>/blobs/uploads/`. The answer is `202` with `Location` and `OCI-Chunk-Min-Length`.
4. `PATCH <Location>` for each part, with `Content-Range: <first>-<last>` and `Content-Length`. Every part
   except the last has the same size: at least `OCI-Chunk-Min-Length`, at most 95 MiB. A different part size
   gets `416`. Use the `Location` of each answer for the next request.
5. After a network error, a `5xx` or a `416`: `GET <Location>` gives `204` with `Range: 0-<last>`. Go on from
   the next byte. If that byte is not on a part boundary, cancel with `DELETE <Location>` and start again.
6. `PUT <Location>&digest=<digest>` (or `?digest=` if the location has no query). `201` when the digest is
   correct, `400 DIGEST_INVALID` if not.
7. Push the manifests: each child manifest of an index by digest, then the top manifest by tag.

The `Location` is always on the registry host. Do not send the registry token to another host.

## 8. Settings file

All Prego client tools read the same settings file: `$XDG_CONFIG_HOME/prego/config.toml`, or
`$HOME/.config/prego/config.toml` if `XDG_CONFIG_HOME` is not set.

```toml
tenant = "acme"
# All keys are optional.
# sts_url = "https://api.prego.k8skill.com/v1/sts/token"
# edge_code = "k7mq"
# audience = "prego.k8skill.com"
# source = "auto"
# oci_hosts = ["oci.example.internal"]
# go_hosts = ["go.example.internal"]
# go_prefixes = ["go.acme.com", "github.com/acme"]
# npm_host = "npm.example.internal"
```

- Order for each value: command-line argument, then the `PREGO_*` environment variable, then the file, then
  the default.
- `edge_code` (`--edge-code`, `PREGO_EDGE_CODE`): the tenant's edge code. `sts_url` can also be the console's
  token URL, `.../v1/sts/token/e/<edge code>`; the client then takes the code from it. Two different codes
  are an error.
- A missing file is not an error. A file that does not parse, an unknown key or a value of the wrong type is
  an error.
- The file never holds a secret. A key such as `api_key`, `token`, `secret` or `password` is an error. Put a
  token in a file and set `PREGO_TOKEN_FILE` or `PREGO_SVID_FILE`, or set `PREGO_API_KEY` in the environment.

## 9. Go modules (GOPROXY protocol)

From prego 0.4.0. The Go host is `go.prego.k8skill.com`. The GOPROXY base of one namespace is
`https://go.prego.k8skill.com/t/<tenant>/<namespace>`. More hosts come from `PREGO_GO_HOSTS`
(comma-separated) and `go_hosts` (section 8), in that order, before the default. The first host is the one
that `prego go publish`, `prego setup go` and `prego exec` use.

### 9.1 GOAUTH helper

`GOAUTH='prego go-auth'` (Go 1.24 or later). Go runs each `GOAUTH` entry that is not `off`, `netrc` or
`git <dir>` as a command line, so the entry is the command itself, with no word `command` in front.

- **First call** (no arguments): the helper reads `GOPROXY` (the environment, else `go env GOPROXY`). For
  each entry on a Prego Go host whose path starts with `/t/<tenant>/`, it prints the URL prefix
  `https://<host>/t/<tenant>/`. Then it prints a blank line, `Authorization: Bearer <registry token>` and a
  blank line. Go sends the header only to URLs under those prefixes. It never sends it to
  `proxy.golang.org` or to a download host.
- One registry token from one STS exchange covers all Prego prefixes. The registry checks the grants,
  cross-tenant grants included. If no tenant is set and `GOPROXY` has exactly one Prego tenant, the helper
  uses that tenant.
- **Retry calls** (Go gives the URL as an argument and the 4xx response on stdin): after a `401` for a Prego
  URL, the helper gets a new token. After any other status, or for a URL that is not a Prego URL, it prints
  the cached token again and makes no STS call.
- **Cache**: one file with mode 0600 in `$XDG_RUNTIME_DIR/prego/`, else in `$TMPDIR/prego-<uid>/`. The
  directory must be a real directory (not a symlink), owned by the user, with mode 0700; the helper makes it
  with mode 0700 if it is missing. If a check fails, the helper uses no cache. A cached token is used until
  its expiry minus the margin (`min(60 s, lifetime / 4)`), then the file is deleted.
- **Resource**: if the Prego entries of `GOPROXY` name one namespace, the helper sends that base URL as
  `resource`. With several namespaces or tenants, it sends none.
- With no Prego entry in `GOPROXY`, the helper prints nothing and makes no STS call.

### 9.2 `.netrc` for Go before 1.24

`prego exec -- <command>` writes `machine <host> login <tenant> password <registry token>` to a temporary
file with mode 0600, sets `NETRC` to its path for the command, and deletes the file when the command ends.
Go reads the file once, so the token in it cannot be renewed. `prego exec` prints the token lifetime on
stderr, and a warning when it is less than 10 minutes. From prego 0.6.0, the command also gets the same
token in `PREGO_NPM_TOKEN` and `PREGO_TOKEN` (section 10).
Go sends it as HTTP Basic auth. The Go host takes a registry token as the Basic password. From registry
1.6.0 it takes an API key (`prk_`) only for a module that a Go grant (`ecosystem = go`, not `any`) of the key's
principal matches, when that grant has the actions `read` only and the grant setting `allow_netrc_api_key` is
on (off by default; an admin sets it). Else it answers `401` with `WWW-Authenticate: Bearer realm="prego"` and the text
`prego: use a read-only API key or "prego go-auth"`. A key that can publish or delete is always refused.
Clients should use `prego go-auth` (9.1) or `prego exec` first.

### 9.3 Publish

`prego go publish` builds the zip from the git tree of the tag (`git ls-tree` and `git cat-file`), never from
the working directory, with the file rules of `golang.org/x/mod/zip`. If a module in a subdirectory has no
`LICENSE`, the root `LICENSE` is added, as the go command does. Then:

- Up to 95 MiB: `PUT /t/<tenant>/<ns>/-/publish/<module>/@v/<version>.zip` with `Content-Length`,
  `X-Prego-Go-H1: h1:<base64>` and `X-Prego-Go-Origin: {"VCS":"git","Hash":"<commit>","Ref":"refs/tags/<tag>",
  "Subdir":"<dir>"}` (`Subdir` only for a module in a subdirectory; no URL).
- Above 95 MiB: `POST .../-/publish/<module>/@v/<version>/uploads` with `{"size", "h1", "origin"}` gives
  `{"upload_id", "chunk_bytes"}`. Then `PATCH .../-/uploads/<id>?part=<n>` from 1, each part exactly
  `chunk_bytes` except the last. `204` has `X-Prego-Go-Received` (the bytes so far). A `409` means that part
  is already stored. Then `PUT .../-/uploads/<id>` to finish, or `DELETE` to abort. Before each request,
  the client gets a new token (for `resource` = the namespace base URL) if the current one has less than
  the margin left (section 6), so short tokens do not expire between parts.
- Limits: the zip is at most 300 MiB, compressed and uncompressed (Go itself allows 500 MiB). `go.mod` is at
  most 64 KiB, and the zip has at most 65535 files. The registry refuses a bigger zip. From prego 0.5.0, the
  client refuses it before any request.
- The module path and the version in the URL are case-encoded (`A` becomes `!a`).
- Success is `201 {"module", "version", "h1", "mod_h1"}`. The client fails if the registry's `h1` differs
  from its own. Errors are plain text, and the client shows them as they are.

## 10. npm packages (scoped)

From prego 0.6.0. The npm host is `npm.prego.k8skill.com` (`PREGO_NPM_HOST` or `npm_host` in the settings
file for another host). The registry URL of one namespace is `https://<host>/t/<tenant>/<ns>/`, with the `/`
at the end. Prego serves scoped packages only (`@scope/name`); a scope is registered by one tenant and is
unique across Prego.

### 10.1 Client files

`prego setup npm` writes the scope line and a **reference** to the variable `PREGO_NPM_TOKEN`, never a token:

- npm and pnpm, `.npmrc`: `@<scope>:registry=<registry URL>` and
  `//<host>/t/<tenant>/<ns>/:_authToken=${PREGO_NPM_TOKEN}`. Lines with the same keys are replaced; all other
  lines stay. A token value on the auth line is replaced.
- Yarn 4, `.yarnrc.yml`: `npmScopes.<scope>.npmRegistryServer` and `npmAuthToken: "${PREGO_NPM_TOKEN}"`.
- Bun, `bunfig.toml`: `[install.scopes]` `"@<scope>" = { url = "<registry URL>", token = "$PREGO_NPM_TOKEN" }`.
- The client adds a Yarn or Bun block only when the file has no scopes section. It never rewrites YAML or
  TOML.
- With no `--scope`, the client reads `GET /v1/admin/tenants/<tenant>/npm/scopes` with an `admin:read` admin
  token (section 4), and uses the scope if there is exactly one. A scope is accepted with or without `@`.

### 10.2 Tokens

- npm, pnpm, Yarn and Bun send `Authorization: Bearer <registry token>`. The npm host accepts only registry
  tokens. It answers `401` with `{"error": "..."}` for any other kind, and a special message when it gets the
  literal text `${PREGO_NPM_TOKEN}` (the variable was not set).
- `prego exec -- <command>` runs the command with a fresh registry token in `PREGO_NPM_TOKEN` and
  `PREGO_TOKEN`. `prego npm-env` prints `export PREGO_NPM_TOKEN='<token>'` on stdout and the lifetime on
  stderr. `prego token` prints the token only.
- The client sends no `resource` for the npm host yet. The lifetime is the one for all your grants.
- A single command that runs longer than the token lifetime gets `401` part way. The client does not renew
  the variable during a command.

### 10.3 Trusted publishing

npm 11.5.1 and later exchange a CI ID token on the npm host itself, with audience `npm:<npm host>`, and get a
normal registry token. The STS rules, rate limits and audit apply. On any failure npm uses the `.npmrc`
token. The Prego client has no part in this exchange.

## 11. Device login (`prego login`)

From registry 1.5.0. A person on a laptop logs in with the console sign-in. CI never uses it: CI uses a workload
identity or an API key (section 5). All paths carry the edge code, which picks the tenant.

### 11.1 Start

```
POST https://api.prego.k8skill.com/v1/sts/device/e/<edge code>/start
Content-Type: application/json

{"client": "prego-cli/0.7.0", "access": [{"ecosystem": "any", "actions": ["read"]}]}
```

- Do not send `tenant`: a body with `tenant` gets `400 invalid_request`.
- `access` items: `ecosystem` (`any`, `cargo`, `oci`, `go`, `npm`), `namespace` (optional, default `default`)
  and `actions` (`read`, `publish`, `delete`; `delete` means yank and delete). `prego login` asks for read;
  `prego login --publish` asks for read and publish. The person can approve only access within their role.
  Publish and delete need a passkey check in the console.
- Answer `200`: `{"device_code", "user_code", "verification_uri", "verification_uri_complete", "expires_in":
  300, "interval": 5}`. Show `verification_uri` and `user_code`. Never show `device_code`.
- Too many pending requests (10 per IP address and per tenant): `429 {"error": "rate_limited"}` with
  `Retry-After`.

### 11.2 Poll

```
POST https://api.prego.k8skill.com/v1/sts/device/e/<edge code>/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=<device code>
```

As RFC 8628: wait `interval` seconds between polls. `400` with `error`:

| `error` | Client action |
| --- | --- |
| `authorization_pending` | Poll again after `interval`. |
| `slow_down` | Add 5 s to `interval`, then poll again. |
| `expired_token` | Stop: the request expired. Tell the person to run `prego login` again. |
| `access_denied` | Stop: the person denied the request in the console. |

Answer `200`: the fields of section 2, plus `refresh_token` and `session`: `{"id": "dvs_...", "name",
"access": [{"ecosystem", "namespace", "actions"}], "idle_expires_at", "expires_at"}` (Unix seconds). Store
the refresh token and the session (section 11.4) before you use the registry token.

### 11.3 Refresh

```
POST https://api.prego.k8skill.com/v1/sts/token/e/<edge code>
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<refresh token>&resource=<registry base URL>
```

- `resource` is optional, as in section 1. `tenant` is not needed; if it is sent, it must be the session's
  tenant.
- Answer `200`: the fields of section 2, plus a new `refresh_token` and `session` (`id`, `idle_expires_at`,
  `expires_at`). The old refresh token stops working. Store the new one before you use the registry token.
- A refresh token that was used in the last 10 s gets the same answer as its first use (parallel processes).
  A use after that ends the whole session (a theft signal).
- An ended session (revoked, expired or reused): `400 {"error": "invalid_grant", "error_description": "the
  login session ended; run prego login again"}`. Delete the local session and show that text.
- An ended trial of the tenant: `401 invalid_grant` with the trial text of section 2. The session stays: keep
  it, and show the text. Delete the local session only on a `400 invalid_grant`.
- A rate limit or a full stop of the tenant stays `429 rate_limited`, as in section 2.2. A stop of the tenant
  (its usage limit) is not retried for long: show the text, and tell the person to try again after the reset
  or to ask the owner. The same applies to a stop during the poll (11.2).

Client behavior:

- Take an exclusive lock around a refresh (a lock file that holds no secret), so that parallel processes of
  one user do not use the same refresh token. Keep the registry tokens with the session in secure storage, and
  use a stored one while it is fresh (section 6, cache margin).
- Never write a registry token from a session to a plain file: no `.netrc` file (`prego exec`), and no
  `prego go-auth` file cache.

### 11.4 Storage

The client keeps the session only in secure storage: the macOS Keychain, the Windows Credential Manager, the
Secret Service on a Linux desktop, else the kernel keyring of the Linux user session (lost at logout or
reboot). There is no plain file fallback. Without secure storage, `prego login` stops and tells the person to
use `PREGO_API_KEY` or a workload identity.

### 11.5 Logout

```
POST https://api.prego.k8skill.com/v1/sts/device/e/<edge code>/revoke
Content-Type: application/x-www-form-urlencoded

refresh_token=<refresh token>
```

Always `200 {}`, also for an unknown or revoked token. It ends the whole session. The client deletes the local
session also when the call fails, and says so.

## 12. Release Variables (registry 1.8.0, prego 0.8.0)

Release Variables are plain settings on the tenant, a namespace or a package version. They are not secrets:
everyone who can pull the release can read them.

### 12.1 Requests

The routes are on the STS host, with the plain path (no edge code) and a registry token from section 1
(`Authorization: Bearer <registry token>`):

| Method and path | Purpose |
| --- | --- |
| `GET /v1/vars/resolve?ref=<tenant>/<namespace>/<package>@<version>` | The merged view of the three levels. |
| `GET /v1/vars/sets?tenant=&level=[&namespace=][&package=&version=][&version_number=n]` | One set: its current version, or version `n`. |
| `PUT /v1/vars/sets` `{tenant, level, namespace?, package?, version?, variables, message?, if_current?}` | Push a new version. `variables` is the whole map. `201` for a new version, `200` when the content is the same. |
| `GET /v1/vars/sets/{rvs_id}/versions` | `{items: [...]}`, newest first. |
| `POST /v1/vars/sets/{rvs_id}/current` `{version, reason}` | Move the `current` pointer. No new version. |

No access gives `404`, never `403`, so a set's existence does not leak. Read but no `publish` gives `403` on a
write.

### 12.2 Canonical form and hashes

- The canonical form of a map is RFC 8785 (JSON Canonicalization Scheme) in UTF-8: keys sorted by UTF-16 code
  units, no whitespace, numbers as ECMAScript prints an IEEE 754 double, minimal string escapes.
- A set version's `hash` is `sha256:<64 hex>` of the canonical form of its `{key: value}` map.
- The `resolved_hash` of a resolve is the same hash of the merged `{key: value}` map. A client must compute it
  again from the values in the answer and refuse the answer if it differs. `prego env pull --expect` compares
  it and exits with code 3 on a mismatch.

### 12.3 Environment output

`KEY='value'` lines, sorted by key. Every value is in single quotes, and a `'` becomes `'\''`. A JSON value
(not a string) is its canonical JSON text. Keys match `^[A-Za-z_][A-Za-z0-9_]{0,127}$`, so each one is a valid
shell variable name. A client checks the key again before it writes a line.

## 13. Python packages (registry 1.9.0, prego 0.9.0)

The Python host is `pypi.prego.k8skill.com` (`PREGO_PYPI_HOST` or `pypi_host` in the settings file for another
host). Each namespace has one index. Prego serves the simple repository API (PEP 503 HTML and PEP 691 JSON,
API version 1.1) and the upload API of twine. It does not copy packages from pypi.org.

| URL | Use |
| --- | --- |
| `https://<host>/t/<tenant>/<ns>/` | The base URL, and the STS `resource` for a Python token. The `/` at the end is part of it. |
| `<base>simple/` | The index for uv, pip and Poetry. `Accept: application/vnd.pypi.simple.v1+json` gives JSON. |
| `<base>legacy/` | The upload URL for twine, `uv publish` and `prego python publish`. |

### 13.1 Tokens

- A client asks the STS for a Python token with `resource` = the base URL of the namespace. A Python token is
  accepted on the Python host for 30 minutes on every plan. On the other hosts the same token keeps the
  lifetime of their grants.
- The Python host takes `Authorization: Basic` with any username (`__token__`, the tenant or empty) and the
  registry token as the password, or `Authorization: Bearer <registry token>`. A read-only API key also works as
  the Basic password; publishing never uses an API key.
- No token, a wrong token or an expired token: `401` with `WWW-Authenticate: Basic realm="prego"`. No access:
  `404`. There are no anonymous reads.
- `prego token --python [--url <url>]` prints a Python token. The tenant and namespace come from the URL
  (`/t/<tenant>/<ns>/`), else from the settings and `--namespace` (default `default`). A URL on another host
  is refused: a token never goes to another host. With a workload identity or an API key, the token is cached
  in a private directory (`$XDG_RUNTIME_DIR/prego/`, else `$TMPDIR/prego-<uid>/`, mode 0700; the file has
  mode 0600) until its expiry minus 60 s. A login session keeps its tokens in secure storage only.

### 13.2 Client settings

- `prego setup python` writes a uv index named `prego` with `explicit = true` and `authenticate = "always"`,
  and `[tool.uv.sources]` lines `<project> = { index = "prego" }`; or a Poetry source named `prego` with
  `priority = "explicit"`. It keeps all other lines and never writes a token. Without `--project`, it reads the
  JSON root index with a Python token and uses `projects[].name`; if that fails, the sources table gets a
  comment line.
- `prego exec` in the Python mode sets `UV_INDEX_PREGO_USERNAME` and `UV_INDEX_PREGO_PASSWORD`,
  `UV_PUBLISH_USERNAME`, `UV_PUBLISH_PASSWORD` and `UV_PUBLISH_URL`, `TWINE_USERNAME`, `TWINE_PASSWORD` and
  `TWINE_REPOSITORY_URL`, `POETRY_HTTP_BASIC_PREGO_USERNAME` and `POETRY_HTTP_BASIC_PREGO_PASSWORD`,
  `PREGO_TOKEN`, and with `--pip` `PIP_EXTRA_INDEX_URL` (the index URL with `__token__:<token>@`). The username
  is `__token__`.

### 13.3 Upload

`POST <base>legacy/` with `multipart/form-data`: the fields `:action` = `file_upload`, `protocol_version` = `1`,
`name`, `version`, `filetype` (`bdist_wheel` or `sdist`), `pyversion` (the wheel's Python tag, or `source`),
`sha256_digest`, and the file in `content`. At most 90 MiB per file and 100 files per release. The name and
version of the filename must be those in the metadata. A filename can be used one time only, also after a
delete: `400 File already exists.` Every refusal is `400` with one line of text, as on pypi.org.

## 14. Snippets (registry 1.24.0, prego 1.0.0)

A snippet is a named set of UTF-8 text files with immutable numbered versions. The routes are on the control
host, with the plain path (no edge code) and a registry token from section 1. A normal registry token covers
snippets; the grants decide (`snippet` or `any` ecosystem, `package_glob` on the snippet name).

### 14.1 Requests

`<s>` is `/v1/snippets/<tenant>/<namespace>/<snippet>`. `<v>` is a version number, a tag, `sha256:<hex>` or
`current`.

| Method and path | Grant | Purpose |
| --- | --- | --- |
| `GET /v1/snippets/<tenant>/<namespace>?limit=&after=` | read | `{items: [{name, current_version, current_hash, version_count, updated_at}], next}`. Only the snippets your grants match; no grant gives an empty list. |
| `PUT <s>?message=&if_current=&tag=`, body `.tar.gz` (`application/gzip`) or `.tar` | publish | Push. `201` `{created: true, version: {number, hash, file_count, size_bytes}}`; `200` with `created: false` when the hash is the current hash. |
| `GET <s>` | read | `current` number and hash, version count, tags. |
| `GET <s>/versions?limit=&after=` | read | `{items: [{number, hash, size_bytes, file_count, pushed_by, created_at, message, tags, current}], next}`, newest first. |
| `GET <s>/v/<v>?expect=` | read | `{version, hash, files: [{path, mode, size, sha256}]}`. `ETag` is the version hash. |
| `GET <s>/v/<v>/files/<path>?expect=` | read | One file, `text/plain; charset=utf-8`. |
| `GET <s>/v/<v>.tar.gz?expect=` | read | The version in the fixed tar form (14.3). |
| `GET <s>/diff?from=<v>&to=<v>` | read | `{from, to, added: [{path, sha256}], removed, changed: [{path, old_sha256, new_sha256, diff}], truncated}`. At most 1 MiB of diff text. |
| `PUT <s>/tags/<tag>` `{"version": <v>}` | publish | Create a tag. A second write of the same tag is `409 conflict`. |
| `POST <s>/current` `{"version": <v>, "reason": "..."}` | publish | Move `current` (rollback or roll forward). No new version. `{current_version, current_hash}`. |

- Every read answer has `X-Prego-Snippet-Version`, `X-Prego-Snippet-Hash` and `X-Prego-Encryption: none`, and
  version metadata has `"encryption": {"mode": "none"}` (reserved for a later add-on). A missing header or field
  is `none`. A client that sees any other mode stops and uses none of the content.
- Files and tarballs come with
  `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox`.
- `expect=sha256:<hex>` on a read gives `412 hash_mismatch` when the selected version has another hash.
  `if_current=sha256:<hex>` on a push gives `409 conflict` when `current` has another hash.
- No grant or no such snippet: `404`. Read but no publish: `403` on a write. Other errors: `400 snippet_invalid`
  (with `path` and `reason`), `400 invalid_field`, `403 plan_limit`, `413 file_too_large`,
  `413 version_too_large`, `413 upload_too_large`, `422 looks_like_secret` (with `path` and `line`, never the
  value), `429 rate_limited` (with `Retry-After`).
- Names: a snippet name matches `[a-z0-9][a-z0-9._-]{0,127}`. A tag matches `[A-Za-z0-9][A-Za-z0-9._+-]{0,127}`,
  is not all digits, is not `current`, does not start with `sha256` and does not end in `.tar.gz`.

### 14.2 Content and the version hash

- At most 100 files, each at most 1 MiB, together at most 8 MiB; an upload is at most 8 MiB. Every file is UTF-8
  with no NUL byte.
- A path is relative and `/` separated, at most 255 bytes, unique, with no empty, `.` or `..` segment, no leading
  `/` and no `\`, no control character (U+0001 to U+001F, U+007F to U+009F) and no bidi control (U+202A to U+202E, U+2066 to
  U+2069). Names are decoded as UTF-8 and refused when they are not valid UTF-8. No two paths are equal after
  Unicode NFC and lowercase, and no path is also a folder of another path after that folding (`a` and `a/b`, `A` and `a/b`). In a tarball, a leading `./` is removed and directory entries are skipped. Symlinks, hard
  links and devices are refused.
- The mode is `"0755"` when the owner execute bit is set, else `"0644"`.
- The version hash: one entry `{"path", "mode", "size", "sha256"}` per file (`mode` the text `"0644"` or
  `"0755"`, `size` an integer, `sha256` the 64 lowercase hex of the file bytes), sorted by the UTF-8 bytes of
  `path`, in `{"files": [...]}`, in RFC 8785 canonical form (section 12.2). The hash is `sha256:` and the hex
  SHA-256 of those bytes. `prego snippet hash` computes it offline. The shared test vectors are in
  `prego/tests/vectors/snippets/`.

### 14.3 Fixed tar form

Paths sorted by their bytes; ustar headers; type `0` only, no directory entries; mode `0644` or `0755`; mtime 0;
uid and gid 0; empty user and group names; a pax `x` header with a `path` record only for a path that does not
fit the ustar name and prefix fields; two zero blocks at the end; gzip level 6. Two gzip implementations can
give other compressed bytes for the same tar, so a client compares hashes of the file list, never of the
tarball.

### 14.4 Client behavior

- `prego snippet get` reads the file list, computes the version hash from it and refuses an answer whose
  `hash` or `X-Prego-Snippet-Hash` differs. It then reads each file from `<s>/v/sha256:<hash>/files/<path>`, so
  every file comes from that one version, and checks its size and SHA-256. With `--expect`, a mismatch (local or
  `412`) exits with code 3 and writes nothing.
- It writes to a new or empty folder only, creates every folder itself, refuses a path that leaves the folder,
  never overwrites, and sets mode `0644` or `0755`. On an error, it removes what it wrote.
- `--tar` unpacks the tarball in memory and checks the hash of its file list before it writes the tarball.
- An encryption mode other than `none`, in the `X-Prego-Encryption` header of any read or in `encryption.mode`
  of the file list, the diff or a history item, exits with code 2 and the message `this snippet uses encryption
  mode <m>, which this prego version cannot read`. Nothing is written: `get` makes its folder only after every
  file is read and checked.

## 15. Context (registry 1.25.0, prego 1.1.0)

Agent context: a *context* is a named place in a namespace that holds *checkpoints*. A checkpoint is a set of
UTF-8 text files saved at one time, with metadata. Checkpoints do not change and are numbered (`seq`, never
used again, also after a removal). The routes are on the control host, with the plain path and a registry token
from section 1; the grants decide (`context` or `any` ecosystem, `package_glob` on the context name; `read`,
`publish` and `delete`).

### 15.1 Requests

`<c>` is `/v1/context/<tenant>/<namespace>/<context>`. `<sel>` is `latest` (the default), a checkpoint number,
a tag or `sha256:<hex>`; `latest` takes `session=<s>` for the latest checkpoint of one session.

| Method and path | Grant | Purpose |
| --- | --- | --- |
| `PUT <c>?session=&parent=&trigger=&message=&tag=`, body `.tar.gz` (`application/gzip`) or `.tar`, labels in `X-Prego-Labels` (a JSON object) | publish | Save. `201` for a new checkpoint, `200` when the hash is the hash of the latest checkpoint of the same session. The answer is the checkpoint item plus `created`, and `dropped: {seq}` when `drop_oldest` removed a checkpoint. `Content-Length` is required (`411 length_required`). |
| `GET /v1/context/<tenant>/<namespace>?limit=&after=` | read | `{items: [{name, latest_seq, latest_hash, checkpoint_count, updated_at, ...}], next}`. Only the contexts your grants match; no grant gives an empty list. |
| `GET <c>` | read | `{name, latest_seq, latest_hash, checkpoint_count, keep_days, on_full, tags: [{tag, seq}], created_at, updated_at}`. |
| `GET <c>/checkpoints?session=&agent=&trigger=&limit=&after=` | read | `{items: [checkpoint item], next}`, newest first, at most 1,000 per page. |
| `GET <c>/at/<sel>?session=&expect=` | read | The checkpoint item and `files: [{path, mode, size, sha256}]`. `ETag` is the hash. |
| `GET <c>/at/<sel>/files/<path>?session=&expect=` | read | One file, `text/plain; charset=utf-8`, with `X-Prego-Context-File-Mode` and `X-Prego-Context-File-Sha256`. |
| `GET <c>/at/<sel>/content?session=&expect=` | read | The checkpoint as it was saved (`.tar.gz` or `.tar`). |
| `PUT <c>/tags/<tag>` `{"checkpoint": <sel>}` | publish | Create a tag: `201`. `200` when the tag already names that checkpoint; `409 conflict` when it names another one. |
| `PATCH <c>` `{"keep_days": <n>, "on_full": "refuse" \| "drop_oldest"}` | publish | Change the settings. |
| `DELETE <c>/at/<sel>` | delete | Remove one checkpoint. |
| `DELETE <c>/sessions/<s>` | delete | Remove every checkpoint of one session. `404` when the session has no checkpoint. |

- A checkpoint item: `{seq, hash, created_at, size, file_count, trigger, session, agent, tags, message, latest, parent,
  stored_bytes, format, encryption}` (`format` is `tar.gz` or `tar`).
- Metadata: `agent` (the principal of the token; a client cannot set it), `session` (at most 128 characters),
  `parent` (a hash), `trigger` (`compact`, `stop`, `manual` or `schedule`), a message (at most 200
  characters) and at most 16 labels (key at most 64 characters, value at most 256, 2 KiB together).
- Every read with content has `X-Prego-Context-Seq`, `X-Prego-Context-Hash` and `X-Prego-Encryption: none`,
  and checkpoint metadata has `"encryption": {"mode": "none"}` (reserved for a later add-on). A missing header
  or field is `none`. A client that sees any other mode stops and uses none of the content.
- `expect=sha256:<hex>` gives `412 hash_mismatch` (with `expected`, `hash` and `seq`) when the selected checkpoint
  has another hash.
- No grant or no such context: `404`. Read but no publish: `403`. Other errors: `400 checkpoint_invalid` (with
  `path` and reason), `400 invalid_field`, `403 plan_limit`, `409 conflict`, `413 file_too_large`,
  `413 checkpoint_too_large`, `413 upload_too_large`, `422 looks_like_secret` (with `path` and `line` of the first
  match and `secrets: [{path, line}]` for all, never the value), `429 rate_limited`.
- A context name follows the snippet name rule; a tag follows the snippet tag rule (14.1) and is not `latest`.
- Retention: checkpoints without a tag are removed after `keep_days`, except the newest checkpoint of the
  context. At the plan's checkpoint limit, `on_full = refuse` refuses the save with `403 plan_limit`;
  `drop_oldest` removes the oldest checkpoint without a tag and saves.

### 15.2 Content and the checkpoint hash

- At most 1,000 files, each at most 32 MiB, together at most 128 MiB; an upload is at most 32 MiB. Every file is
  UTF-8 with no NUL byte. Binary files are refused with `400 checkpoint_invalid`.
- The path and entry rules, the mode and the fixed tar form are those of Snippets (14.2, 14.3).
- The checkpoint hash is the version hash of 14.2 over the stored files. `prego context hash` computes it
  offline, after redaction (15.3), so it is the hash that a save of the same folder gives.

### 15.3 Client behavior

- Redaction, on by default: before the upload, `prego context save` replaces strings shaped like a Prego API
  key (`prk_`), a PEM private key, an AWS access key ID (`AKIA`, `ASIA`), a GitHub token (`ghp_`,
  `github_pat_`), a GitLab token (`glpat-`), a Slack token (`xox?-`), a Stripe live key (`sk_live_`) or a JWT
  with `[REDACTED:<kind>]`, and prints how many strings it replaced, never the strings. The kinds are
  `prego_api_key`, `private_key`, `aws_access_key_id`, `github_token`, `github_pat`, `gitlab_token`, `slack_token`,
  `stripe_live_key` and `jwt`; the shared test cases are in `prego/tests/vectors/secrets/`. `--no-redact` turns it
  off. The registry checks every file again and refuses a match with `422 looks_like_secret`.
- A refused save (an error from the registry or the token exchange, or an upload over the limit) is kept in
  `./.prego-context/<context>-<YYYYMMDDTHHMMSSZ>.tar.gz` (mode `0600`). `prego` prints the path and the error and
  exits with code 4.
- `prego context restore` reads the file list, computes the hash from it and refuses an answer whose hash or
  `X-Prego-Context-Hash` differs. It then reads `<c>/at/sha256:<hash>/content`, unpacks it in memory and checks
  that its files give the same hash. With `--expect`, a mismatch (local or `412`) exits with code 3. It writes
  to a new or empty folder only, refuses a path that leaves the folder, never overwrites, and sets mode `0644`
  or `0755`.
- An encryption mode other than `none`, in `X-Prego-Encryption` or in the metadata (`encryption.mode` or
  `enc_mode`), exits with code 2 and the message `this checkpoint uses encryption mode <m>, which this prego
  version cannot read`. Nothing is written.

## 16. SQLite snapshots (registry 1.26.0, prego 1.2.0)

A *database* is a named place in a namespace that holds *snapshots*. A snapshot is one SQLite database file,
saved at one time, with metadata. Snapshots do not change and are numbered (`seq`, never used again). Prego is
for sharing: it gives no point-in-time recovery. The routes are on the control host, with the plain path and a
registry token from section 1; the grants decide (`sqlite` or `any` ecosystem, `package_glob` on the database
name; `read`, `publish` and `delete`).

### 16.1 Requests

`<d>` is `/v1/sqlite/<tenant>/<namespace>/<database>`. `<sel>` is `latest` (the default), a snapshot number, a
tag or `sha256:<hex>`.

| Method and path | Grant | Purpose |
| --- | --- | --- |
| `PUT <d>?message=&tag=`, body one gzip frame (`application/gzip`), with `Content-Length` (required), `X-Prego-File-Sha256: <hex>`, `X-Prego-Snapshot-Hash: sha256:<hex>` and the labels in `X-Prego-Labels` (an ASCII JSON object) | publish | Save a snapshot of one frame. `201` for a new snapshot, `200` when the hash is the hash of the latest snapshot. The answer is the snapshot plus `created` and `rotated: [seq, ...]` (the snapshots that `keep_count` removed; `[]` for no change). |
| `POST <d>/uploads` `{"frames": n, "file_sha256": "<hex>", "snapshot_hash": "sha256:<hex>"}` | publish | Open an upload session for more than one frame: `{id, expires_at}`. |
| `PUT <d>/uploads/<id>/frames/<i>`, body one gzip frame, `Content-Length` required | publish | Send frame `i` (from 0): `{index, hash}`. A frame sent again replaces the one before. |
| `POST <d>/uploads/<id>/commit` `{"message", "labels", "tag"}` (all optional) | publish | Check the frames and make the snapshot: the same answer as the one-frame `PUT`. After a refusal for a plan or rate reason the session stays open, so the commit can be sent again; after a refusal for a file or hash reason the session is removed. |
| `DELETE <d>/uploads/<id>` | publish | Cancel a session: `{ok: true}`. |
| `GET /v1/sqlite/<tenant>/<namespace>?limit=&after=` | read | `{items: [{name, latest_seq, latest_hash, snapshot_count, stored_bytes, updated_at}], next}`: the databases your grants match. `next` is a name, or null. |
| `GET <d>` | read | The database: `{id, namespace, name, latest_seq, latest_hash, snapshot_count, stored_bytes, keep_count, keep_days, last_save_at, created_at, updated_at, updated_by, tags: [{tag, seq}]}`. |
| `GET <d>/snapshots?agent=&limit=&after=` | read | `{items: [snapshot], next}`, newest first, `limit` 1 to 1,000 (default 100). `next` is a seq, or null. |
| `GET <d>/at/<sel>?expect=` | read | The snapshot plus `labels`, `tables`, `indexes`, `names_complete` and `frames: [{index, hash, bytes, stored}]`. |
| `GET <d>/at/<sel>.db.gz?expect=` | read | The snapshot (`application/gzip`): the gzip members of the frames in order, which together are a valid `.gz` of the database file. |
| `PUT <d>/tags/<tag>` `{"snapshot": <sel>}` | publish | Create a tag: `201 {tag, seq, hash}`. `200` when the tag already names that snapshot; `409 conflict` when it names another one. |
| `PATCH <d>` `{"keep_count": <n>, "keep_days": <n>}` (one or both) | publish | Change rotation: the database. |
| `DELETE <d>/at/<sel>` | delete | Remove one snapshot: `{ok, deleted, purge_after}` (after the restore period of the plan). |
| `DELETE <d>` | delete | Remove the database and all its snapshots: `{ok, purge_after}` (after the restore period of the plan). |

- A snapshot: `{seq, hash, created_at, file_bytes, stored_bytes, frame_count, file_sha256, page_size, page_count,
  text_encoding, user_version, application_id, client_check, agent, message, tags, latest, encryption}`. A
  snapshot or database pending deletion also has `deleted_at`, `deleted_by` and `purge_after`.
- Metadata: `agent` (the principal of the token; a client cannot set it), a message (at most 200 characters), at
  most 16 labels (key at most 64 characters, value at most 256, 2 KiB together; keys that start with `prego.` are
  kept), and the values from the database header: page size, page count, text encoding (1, 2 or 3; 0 only for an
  empty database), `user_version`, `application_id`, and the table and index names on page 1 (`names_complete`
  is false when page 1 does not hold them all).
- The client check: the reserved label `prego.check`, with `quick_check:ok`, `integrity_check:ok` or `none`. It
  is the client's statement, shown as `client_check`; it does not count toward the label limits.
- `GET <d>/at/<sel>` and `.db.gz` have `ETag: "<snapshot hash>"`, `X-Prego-Sqlite-Seq`, `X-Prego-Sqlite-Hash`,
  `X-Prego-File-Sha256` and `Cache-Control: private, no-store`.
- Snapshot metadata has `"encryption": {"mode": "none"}`, and every read has `X-Prego-Encryption: none`
  (reserved for customer-held keys). A missing header or field is `none`. A client
  that sees any other mode stops and writes nothing.
- `expect=sha256:<hex>` gives `412 hash_mismatch` (with `expected`, `hash` and `seq`) when the selected snapshot
  has another hash.
- No grant or no such database: `404`. Read but no publish: `403 forbidden`. Other errors:
  - `400 sqlite_invalid` with `reason`: `not_sqlite` (also an encrypted database or a file of 0 bytes),
    `bad_page_size`, `bad_header`, `bad_length`, `bad_page_count` or `bad_gzip`.
  - `400 invalid_field` with `field`, and `reason: snapshot_hash_mismatch` or `file_sha256_mismatch`, or
    `missing: [i, ...]` on a commit with frames that did not arrive.
  - `403 plan_limit`, `409 conflict` (with `tag`), `411 length_required`, `413 database_too_large`,
    `413 frame_too_large`, and `429 rate_limited` (a second save of a database within 60 s, or 10 open upload
    sessions; with `Retry-After`).
- A database name follows the snippet name rule; a tag follows the snippet tag rule (14.1), is not `latest` and
  does not end in `.db.gz`.
- Rotation: when a save takes a database over `keep_count` (default 20), the oldest snapshot without a tag is
  removed; snapshots without a tag older than `keep_days` (default 30) are removed each day. The newest snapshot
  is never removed by rotation.

### 16.2 Frames and the snapshot hash

- A frame is 64 MiB of the database file; the last frame is shorter. Each frame is sent as one
  gzip member, at most 95 MiB compressed.
- The frame hash is the `sha256` of the uncompressed frame, written `sha256:<64 lowercase hex>`.
- The snapshot hash is the `sha256` of one UTF-8 line `sha256:<64 lowercase hex>\n` for each frame, in frame
  order, written `sha256:<hex>`.
- The file hash is the `sha256` of the whole file, as 64 lowercase hex characters.
- The shared test vectors (files, their hashes and header values, and the files that are refused) are in
  `prego/tests/vectors/sqlite/`.
- Two copies that SQLite makes of the same, unchanged database are the same bytes, with the online backup API
  and with `VACUUM INTO`. So a save of an unchanged database gives the same snapshot hash, and Prego makes no new
  snapshot.

### 16.3 Client behavior

- `prego sqlite save` opens the database read-only with SQLite. A WAL database that no connection holds (no
  `-wal` and no `-shm` file) is opened read-write instead, with no write, so that SQLite checkpoints the empty WAL
  and removes the `-wal` and `-shm` files at close; if that open fails it is opened read-only, and in a folder
  that the user cannot write, as immutable. The immutable read assumes that no other user with write access to
  the folder starts a WAL connection during the copy; if one does, the `quick_check` on the copy is the guard,
  and a failed check exits with code 5. It copies it with the online backup API (all
  pages in one read transaction), or with `VACUUM INTO` (`--compact`), into a private folder in the temporary
  folder. It reads no database bytes directly, except the first 20 bytes of the header (to find the journal
  mode). It removes the copy at the end.
- It runs `PRAGMA quick_check` on the copy (`--check full`: `integrity_check`; `--check none`: no check), opened
  read-only as immutable. A failed check exits with code 5 and sends nothing.
- It refuses a file of 0 bytes (SQLite would open it as an empty database).
- Before it sends anything, it reads `GET <d>`. When `latest_hash` is the snapshot hash of the copy, it sends
  nothing, prints the no-op line and exits with 0 (with `--tag`, it sends `PUT <d>/tags/<tag>` for the latest seq).
  A `404` (no database yet), or any other answer, goes on with the save. So a save of the same data is a no-op even
  within the one-save-per-minute limit, which the server checks before it knows the bytes.
- One frame: one `PUT`. More frames: an upload session; a frame or a commit that fails with a network error, a
  `5xx` or a `429` is sent again (at most 3 times, after `Retry-After`, at most 60 s). On any other failure the
  client cancels the session.
- A save that Prego refuses, or that cannot be sent, exits with code 4.
- `prego sqlite restore` reads the metadata, then `<d>/at/sha256:<hash>.db.gz`, and writes it to
  `<target>.prego-tmp`. It checks the frame hashes, the snapshot hash, the file hash and the size against the
  metadata, the `ETag` and the `X-Prego-Sqlite-Hash` and `X-Prego-File-Sha256` headers, and runs `PRAGMA quick_check` on the new file (opened as immutable). Then it renames the file to the
  target. If a check fails, the new file is removed and the target does not change (`quick_check`: exit code 5).
- It refuses to replace a database with a `-wal` or `-journal` file next to it, unless `--force`, which also
  removes the `-wal`, `-shm` and `-journal` files so that SQLite does not apply them to the new file.
- `--expect`: a mismatch (local or `412`) exits with code 3 and writes nothing. An encryption mode other than
  `none` exits with code 2 and writes nothing.
- `prego sqlite prune` lists the snapshots and removes them one at a time with `DELETE <d>/at/<seq>`. It never
  removes a tagged snapshot or the newest one, and asks first (without a terminal it needs `--yes`).
- `prego sqlite hash <file.db> [--compact]` prints, offline, the snapshot hash that a save would give.
