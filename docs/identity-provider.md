# Identity provider

The identity provider is an OAuth 2.0 authorization server for the
[client credentials grant](https://www.rfc-editor.org/rfc/rfc6749#section-4.4) and the
[authorization code grant](https://www.rfc-editor.org/rfc/rfc6749#section-4.1), with
[resource indicators](https://www.rfc-editor.org/rfc/rfc8707) and [token exchange](https://www.rfc-editor.org/rfc/rfc8693)
for a service calling another on behalf of the user (see [Clients](#clients)), built with the
state machine, the HTTP [inbox](https://the-backend-project.github.io/backend/inbox/), which receives its requests, and the HTTP [outbox](https://the-backend-project.github.io/backend/outbox/), with which it
redeems codes at the upstream providers users sign in with. Clients get access tokens to call other services
with, and the services verify the tokens with the identity provider's public keys, e.g. with the HTTP inbox's
[`bearerToken` authorizer](https://the-backend-project.github.io/backend/http/#access-tokens).

It is also an [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) provider for the
[authorization code flow](https://www.rfc-editor.org/rfc/rfc6749#section-4.1), so web apps can sign users in with it,
and so can public clients that can't keep a secret, such as native apps and MCP clients (see
[Signing users in](#signing-users-in) and [Public clients](#public-clients)), which keep the users signed in with
[refresh tokens](#refresh-tokens). Users sign in with an upstream OpenID Connect provider, e.g. Microsoft
Entra ID, or choose one of several, e.g. Microsoft or Google, so they keep their single sign-on and no passwords are
kept here.

An identity provider is security-critical: every service that trusts its tokens is only as safe as it is. This one is
fully audited, and its behaviour can be read as diagrams:

- Every request that changes anything is an event in the event log, and so is every refusal of a client that
  identified itself: which client registered which clients, which tokens were issued to whom, which users signed in to
  which web apps, and every failed client authentication, with the reason. The log is a complete record, not a
  selection of log lines (see [Model](#model)). Requests that identify no client, e.g. without credentials, are
  answered at once and not stored, as anyone can send them (see [Credentials](#credentials)).
- Each situation an operator needs to see has an event type of its own, with a [severity](https://the-backend-project.github.io/backend/monitoring/#severity),
  e.g. `Token refused`, `Client assertion reused`, `DPoP proof reused`, `Refresh token reused` and `Code reused`, so the monitoring alerts on event types rather than parsing logs.
- The event log never holds a secret, a code, a token, a refresh token, a client assertion or a DPoP proof, only their hashes or the claims of what
  was issued (see [Credentials](#credentials)).
- The transitions of each entity are the code that runs, and the [state diagrams](#model) are generated from them, so
  the flows of registering clients, issuing tokens and signing users in can be reviewed as diagrams that can't drift
  from the code.

It has the [modules of an app](https://the-backend-project.github.io/backend/apps/#modules-of-an-app). `domain` holds the clients, the token requests, the
authorizations and the sign-ins with the upstream provider, which answer the requests with the replies of `Replies`,
whatever the requests are. `api` holds the endpoints: the inbox requests routing to the entities, what they do with
credentials and how their responses are made of the replies, the signing keys, the imported clients, the configuration
and the main class. `backoffice` holds the backoffice.

## Clients

A client is registered with `POST /clients` (see [Endpoints](#endpoints)), or imported from the configuration (see
[Imported clients](#imported-clients)). It has grant types, which say how it gets tokens, and a method of client
authentication, which says how it proves who it is at the token endpoint. Each grant type works with each method of a
confidential client, and a public client only signs users in, and refreshes their tokens:

| Method of client authentication | `client_credentials` grant | `authorization_code` grant | `refresh_token` grant | Token exchange grant |
|---|:-:|:-:|:-:|:-:|
| `client_secret_basic` | ✅ | ✅ | ✅ | ✅ |
| `private_key_jwt` | ✅ | ✅ | ✅ | ✅ |
| `none` | ❌ | ✅ | ✅ | ❌ |

The grant types, `grant_types`, of which a client has one or more:

- `client_credentials`, the default: a service gets an access token of its own, with the scopes and the
  [claims](#claims-of-a-client) of its client, to call other services with.
- `authorization_code`: a web app signs users in with OpenID Connect, with PKCE if it likes, or a public client with
  PKCE, and gets an access token and an ID token of the user. Only if an upstream provider is configured. See [Signing users in](#signing-users-in).
- `refresh_token`, beside `authorization_code` only: the code redemptions of the client get a refresh token too, with
  which it gets new tokens for the user without sending the user through the sign-in again. See
  [Refresh tokens](#refresh-tokens).
- `urn:ietf:params:oauth:grant-type:token-exchange`: a service exchanges a token sent to it for a token for another
  service, one of its `token_exchange_targets`, on behalf of the subject of the token, e.g. an MCP server calling the
  application behind it for the user of the agent. See [Token exchange](#token-exchange).

The methods of client authentication, `token_endpoint_auth_method`:

- `client_secret_basic`, the default: with the client id and secret by HTTP Basic, which every OAuth client supports.
  A secret in the request body is refused (see [Credentials](#credentials)).
- `private_key_jwt`: with a JWT signed with the private key of the client, as in
  [RFC 7523 section 2.2](https://www.rfc-editor.org/rfc/rfc7523#section-2.2) and
  [OpenID Connect Core section 9](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication), as
  Norway's HelseID requires of its clients. See [Client assertions](#client-assertions).
- `none`: a public client, which has no credentials, and names itself by `client_id` in the form, such as a native app
  or an MCP client. See [Public clients](#public-clients).

A client authenticates with its own method only, and with one method at a time: a request with a client assertion and
an Authorization header of any kind, or a secret in its form, is refused with `invalid_request`. Errors are the error
responses of [RFC 6749 section 5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2), with `invalid_client`
responded with 401 and the challenge of HTTP Basic, or with 400 to a request with a client assertion, as a 401 must
have a challenge and client assertions have none.
An unknown client, a wrong secret, a client assertion which isn't valid and a client using another method than its own
get the same response, so the token endpoint does not tell which clients exist, nor how they authenticate. The time
of a refusal may tell it, though: the client assertion of a client of `private_key_jwt` is verified with its keys
before it is refused, while that of an unknown client or of a client of a secret is not (see [Gaps](#gaps)).

A client of the `authorization_code` grant needs `redirect_uris`, the URIs the users are redirected back to it at.
They are absolute `https` URIs without a fragment, or `http` URIs of `localhost`, `127.0.0.1` or `[::1]` for
development, of at most 2000 characters, and an authorization request must give one of them exactly. For a
[public client](#public-clients), an `http` URI of `127.0.0.1` or `[::1]` matches with any port, or none, as a native
app listens on a port the operating system gives it when it starts
([RFC 8252 section 7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)): its host, path and query must still be
the same. `localhost` is compared exactly, as RFC 8252 advises against it, and so are the loopback URIs of confidential
clients. A client may only
use its grant types, and is otherwise refused with `unauthorized_client`:

```json
{"client_id": "webapp", "grant_types": ["authorization_code"], "redirect_uris": ["https://app.example.com/login/oauth2/code/idp"]}
```

```json
{
  "client_id": "webapp",
  "client_id_issued_at": 1794484429,
  "scope": "",
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "redirect_uris": ["https://app.example.com/login/oauth2/code/idp"],
  "token_endpoint_auth_method": "client_secret_basic",
  "client_secret": "...",
  "client_secret_expires_at": 0
}
```

A client which is a service that receives tokens may have a `resource`, the URI the tokens for it name it by, as the
[resource indicators](#resource-indicators) of RFC 8707 do, e.g. the URL of an MCP server. It is unique: a
registration with the resource of another client is refused with 409, without taking its client id, also when the
other client is registered at the same time. A taken client id comes first: a registration whose client id and
resource are both taken, by the same client or by two, is refused as a client id taken. A registration whose client
id is taken is refused with 409, and its `error_description` names
the resource of the client that has the client id, if it has one, e.g. `Client id orders is taken, by the client of
the resource https://orders.example.com`. For programs, such as the import, a refusal for a taken id says which in the
member `taken`, `client_id` or `resource`, beside `error` and `error_description`, as OAuth lets an error response have
other members, and a taken client id has the member `registered_client` with the `client_id` of the client that has
it, and its `resource` and `default_resource` if it has them, e.g. `{"error": "invalid_client_metadata",
"error_description": "...", "taken": "client_id", "registered_client": {"client_id": "orders", "resource":
"https://orders.example.com"}}`. Resources are no secret, as clients send them in token requests, while the rest of
the client, such as its scopes, isn't given away. Neither
RFC 7591 nor RFC 7592 has a way to say this: their only error code for it is `invalid_client_metadata`.

A client may have a `default_resource`, the resource of a client, which its tokens are for when its token request, or
for a web app its authorization request, names none, as most clients of OAuth don't (see
[Resource indicators](#resource-indicators)). It is normalized as a resource is, and isn't checked when the client is
registered, so that clients whose default resources are each other's can be registered, or imported, in any order: a
token request for a default resource which is no client's is refused with `invalid_target`. Startup logs a warning for
an imported client whose default resource is the resource of no imported client as they are registered, as it is then
a mistake unless a client registered through `POST /clients` has it. It also warns of an imported client registered
before with another `resource` or `default_resource` than the configuration gives it, or none. The client is kept as
it was registered, and its default resource is judged as it was registered too.

Not supported are other grant types, e.g. `password`, which are refused with `unsupported_grant_type`, the method
`client_secret_post`, as a secret in the form is refused, and keys a client publishes at a `jwks_uri`. Imported clients
authenticate with `client_secret_basic` only. See also [Gaps](#gaps).

### Public clients

A client that can't keep a secret, such as a desktop or command-line app, or an MCP client such as an agent in an
editor, is a public client: it is registered with `"token_endpoint_auth_method": "none"`, and signs
users in with the authorization code grant and PKCE, as the
[MCP authorization spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) has it do. It
gets no secret and registers no keys:

```json
{"client_id": "cli", "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"], "redirect_uris": ["http://127.0.0.1/callback"]}
```

- It has the `authorization_code` grant, and the `refresh_token` grant if it likes, e.g. an MCP client, which would
  otherwise send the user through the sign-in whenever its access token expires (see [Refresh tokens](#refresh-tokens)).
  A token of the `client_credentials` grant, or a token exchanged, would be anyone's who knows its client id, so its
  registration is refused with 400 with any other grant type.
- It has no `scope` and no `claims`, which are refused, as its tokens can't tell the client apart from anyone using its
  client id: its access tokens have the scopes the sign-in of the user grants, as those of any web app do. It may have
  a `default_resource`, e.g. the MCP server it signs in for, and `dpop_bound_access_tokens`.
- Its authorization request must have a PKCE challenge, `code_challenge` with `code_challenge_method=S256`, and is
  otherwise told `invalid_request` at its redirect URI. PKCE stays optional for confidential clients.
- It names itself at the token endpoint by `client_id` in the form, with no `Authorization` header, no
  `client_secret` and no client assertion. A confidential client that does so, or a public client that sends
  credentials, is refused with 401 `invalid_client`, as any failed client authentication, before the code is
  redeemed. A public client asking for another grant than its own gets `unauthorized_client`.
- Its refresh tokens are rotated at each use, as those of any client, and bound to the key of its DPoP proof if it
  redeemed the code with one, as OAuth 2.1 requires one or the other of a public client (see
  [Refresh tokens](#refresh-tokens)).

```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&client_id=cli&code=...&redirect_uri=http%3A%2F%2F127.0.0.1%3A51004%2Fcallback&code_verifier=...
```

Public clients are registered with `POST /clients` as other clients are, or, as MCP clients aren't known ahead of
time, identified by a Client ID Metadata Document instead, which needs no registration (see below).

### Client ID Metadata Documents

With [Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/),
which the [MCP authorization spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
prefers, a client's `client_id` is an `https` URL, and the document at that URL is its registration, published by the
client itself, e.g. by an MCP client such as an agent in an editor:

```json
{
  "client_id": "https://agent.example.com/oauth/client.json",
  "client_name": "Example agent",
  "redirect_uris": ["http://127.0.0.1/callback"],
  "grant_types": ["authorization_code", "refresh_token"]
}
```

They are off by default, and are turned on with `CLIENT_ID_METADATA_DOCUMENTS` (see [Configuration](#configuration)),
which requires an upstream provider, as such a client only signs users in. A client id only claims who the client is,
anyone can publish a document, and the host of the URL is all that tells who the client is, so the identity provider
trusts clients by their host, as other providers do, by a list of hosts, an allowlist, or by asking the user:

- `trusted`: only the clients of the hosts of `CLIENT_ID_METADATA_HOSTS` are accepted, and their users sign in without
  being asked, as with a registered client. A host is a name, e.g. `agent.example.com`, or `*.` and a domain, e.g.
  `*.example.com`, for its subdomains but not the domain itself. It is trusted on port 443 only, unless it is listed
  with another port, e.g. `agent.example.com:8443`, as the server on another port of a host may be another party's. The authorization request of a client of another host
  is answered with an error page, and its document isn't fetched.
- `any`: the clients of any host are accepted, and the users of the clients of hosts not in `CLIENT_ID_METADATA_HOSTS`
  are asked first, on a consent page, whether to allow the client. The page shows the host of the client id, with its
  port if it isn't 443, as the
  draft recommends, and the `client_name` of the document, if it has one, as the name the client gives itself, and
  warns of a redirect URI on the user's own machine, a loopback URI, which may be any program there, and of one on
  another host than the client id's, which it names, as the code goes there: a document on a host which serves the
  files of its users, e.g. a code hosting site, could otherwise borrow the name of that host. It names the resource the
  client gets access tokens for, if any, which the client may then use as the user. If the user
  allows the client, the sign-in goes on with the upstream provider, and if not, the client is told `access_denied` at
  its redirect URI. The answer is only taken from the page shown, in the browser it was shown in (see
  [Credentials](#credentials)), and the page may not be framed by other sites. The user is asked at every sign-in, as
  the identity provider keeps no session. A user who clicks twice sends the answer twice, and the browser shows the
  response of the last, so an answer repeated is answered as the first was, `Consent answered again`: allowing the
  client again sends the user to the upstream provider again, while the authorization waits for the user to sign in,
  and cancelling again tells the client `access_denied` again. Another answer than the first, or one after the user
  signed in, is answered with an error page, `Consent already answered`. As the redirect URI of such a client is anyone's who publishes a document,
  an invalid request, e.g. without PKCE, with another `response_type` or with `prompt=none`, is answered with an error
  page rather than told the client at its redirect URI before the user allows the client, so that the identity
  provider isn't an open redirector (RFC 9700 section 4.11.2).

The metadata advertises `client_id_metadata_document_supported` when they are on. The identity provider fetches the
document at the authorization request, if it hasn't been fetched, or the one fetched has expired, by an at-most-once
outbox request, so a request is never sent twice, also if the transition is calculated again:

- The URL must be `https`, with a path, and without userinfo, query, fragment or dot segments, and of at most 1000
  characters.
- The host must resolve to public addresses only, not to loopback, private, link-local or other reserved addresses,
  nor IPv6 addresses outside global unicast (2000::/3) or embedding such an IPv4 address, so that the identity
  provider can't be made to call the services next to it. Hosts are resolved on a small pool of threads of their own,
  so that name servers which are slow or never answer can't hold the threads the database driver needs, and a fetch
  that finds the pool busy is refused at once, as unavailable. The trusted hosts listed as they are, e.g.
  `agent.example.com`, are resolved on a pool of theirs, so that filling the other can't keep their clients from
  signing users in. Those trusted by `*.` and a domain are resolved on the pool of the others, as anyone may name any
  number of hosts below the domain, which no cache has, and so fill a pool with them. The document is never fetched through a proxy, e.g. of the
  JVM's `https.proxyHost`, which would resolve the host again itself. Redirects aren't followed, the whole response, its body
  included, must come within 5 seconds, and a document of more than 5 KB is refused as soon as it is seen to be.
- The document must be a JSON object, with `client_id` the URL itself, and `redirect_uris`, which follow the rules of
  the redirect URIs of a public client (see [Clients](#clients)). `grant_types` defaults to `["authorization_code"]`,
  and may have `refresh_token` too. `response_types`, if present, must be `["code"]`. `client_name` is at most 200
  characters, without control or format characters, e.g. bidirectional overrides, which could make the consent page
  read otherwise than it says. `token_endpoint_auth_method` is `none`, the default, or `private_key_jwt`
  with the keys in `jwks`, for a client which keeps a key; `jwks_uri`, `client_secret` and `client_secret_*` methods
  are refused. `dpop_bound_access_tokens` is allowed. Other members are ignored.
- The document is kept as long as its `Cache-Control` `max-age` or `Expires` header says, `Expires` from the
  response's `Date`, or from when it was received if it has none, for at most an hour, and 5 minutes if the response
  says neither. With `no-store` or `no-cache` it is fetched again at every authorization
  request. A document changed since it was last fetched changes the client.

A document which is invalid, or can't be fetched, is refused with an error page and a warning in the event log,
`Metadata document refused` with the reason, or `Metadata document unavailable`. The client is otherwise as a
registered public client: it must use PKCE, has no scopes, and names itself at the token endpoint by its `client_id`,
or with a client assertion of the keys of its document, whose `iss` and `sub` are the URL. The token endpoint uses the
document as it was last fetched, also when it has expired, as the authorization request fetches it again: a client
whose document has never been fetched is refused with 401 `invalid_client`, as an unknown client is.

## Model

| Entity | Description |
|---|---|
| `Client` | A registered client, with its subject if it has one, the hash of its secret or its public keys, its scopes, its claims, its resource and token exchange targets if it has them, and the client id of the client which registered it, or, for a client of a [Client ID Metadata Document](#client-id-metadata-documents), its document as it was last fetched, with when it expires, a `Client document cached` for each fetch. Found by its client id, and as a target by its resource, which are id events of `ClientIds` and therefore unique. |
| `Client registration` | A registration request: accepted, creating a client, or rejected because the client id or the resource is taken. |
| `Token request` | A token request, of any grant: the tokens issued, or why they were refused. A token exchange records the claims of the subject token, never the token itself, and a code redemption or a refresh the user tokens, never the refresh token. Its entity id is the `jti` of the access token. The UserInfo endpoint reads the claims of the user from the token request of the access token. A token request of a client authenticating with a client assertion claims the client id and `jti` of the assertion as an id event of `CredentialIds`, so that the assertion can be used once, and one with a [DPoP proof](#dpop) the thumbprint of its key and its `jti`, so that the proof can be used once. |
| `Authorization` | An authorization request of a web app: whether the user allowed a client of a [Client ID Metadata Document](#client-id-metadata-documents) whose host isn't trusted, with the hash of the token of the consent page, the user who signed in and the code issued, or why it was refused or failed, and the code redeemed. With a refresh token, it is the family of the refresh tokens of the sign-in: the hash of each refresh token issued, the one which may be used, and whether they were revoked, by a refresh token used again or the code redeemed again. Found by the hash of its code, and by those of its refresh tokens, which are id events of `Codes`. |
| `Upstream sign-in` | The user returning from an upstream provider, which looks up the authorization, refusing a callback of another provider than it chose, redeems the code at the provider of the callback and passes the user on to the authorization: the redemption requested, with the provider and the nonce of the sign-in, and the user signed in or the failure passed on. The `Authorization` records the provider chosen too. |
| `Metadata document fetch` | An authorization request of a client of a [Client ID Metadata Document](#client-id-metadata-documents): its document used as it was last fetched, or fetched, validated and cached on the `Client`, which it creates for the first document, before the request is passed on to a new `Authorization`, or why it was refused: a host which may not identify clients, an invalid document, or one which can't be fetched. |
| `MetadataDocumentRequest` | The request fetching a Client ID Metadata Document, an at-most-once [outbox](https://the-backend-project.github.io/backend/outbox/) request. |
| `UpstreamTokenRequest` | The request redeeming the code of the upstream provider, an at-most-once [outbox](https://the-backend-project.github.io/backend/outbox/) request, as a code can be redeemed only once. Its code and PKCE verifier, the client secret of the identity provider and the tokens of its response are [masked](https://the-backend-project.github.io/backend/http/#masking-in-an-outbox). |
| `Answers` | The answer to a request answered at once, e.g. the health check, the public keys, the metadata, or a request without the access token it needs. An entity of the session only, which is not stored. |

Every registration, authorization and token request is an entity of its own, so the event log is a complete record of
who registered which clients, which users signed in to which clients, and which tokens were issued to whom, without the
event log of a client growing with its tokens. A token request reads its client with `Client looked up`, an event
which is [not stored](https://the-backend-project.github.io/backend/entities/#events-and-entities-not-stored).

A refused token request is an event of [severity](https://the-backend-project.github.io/backend/monitoring/#severity) `Warning`, so attempts to guess a secret show
up in the monitoring. A failed client authentication is a `Token refused` with the reason in its data, e.g. an unknown
client, a wrong secret or a client assertion signed with another key, which the client isn't told. A client assertion
used again is a `Client assertion reused` of its own, as it may have been stolen, a DPoP proof used again a
`DPoP proof reused`, and a refresh token used again a `Refresh token reused`, which revokes the refresh tokens of its
sign-in, a `Refresh tokens revoked` of the `Authorization`, as does a code redeemed with a refresh token and redeemed
again, a `Code reused`. So are an authorization request with
an unknown client or redirect URI, and a failed sign-in with the upstream provider.

The client id of a refused token request is the one the request claims, by its Basic credentials or the `iss` of its
client assertion, which isn't authenticated if the request is refused: a refusal for a wrong secret, an invalid client
assertion, an invalid DPoP proof (see [Gaps](#gaps)), or a form which is invalid before the client is authenticated,
e.g. without `grant_type`, may have been sent
by anyone who knows the client id. It tells which client a request claimed to be, e.g. the target of attempts to guess
its secret, not that the client sent it. Only a token issued, or a refusal after the client was authenticated, e.g.
`invalid_scope`, is of the client itself.

The [state diagrams](https://the-backend-project.github.io/backend/diagrams/#state-diagrams-of-entity-types) are drawn from the model by `bin/draw-diagrams.sh`.
Open a diagram in full size and hover over the name of an event for its details.

`Client`:

![State diagram of a client: registered, or its document cached, and looked up](images/com.github.thxmasj.backend.identityprovider.Client.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.Client.svg)

`Client registration`:

![State diagram of a client registration: accepted or rejected](images/com.github.thxmasj.backend.identityprovider.ClientRegistration.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.ClientRegistration.svg)

`Token request`:

![State diagram of a token request: asserted, proven and authenticated, then issued, exchanged, refreshed or refused](images/com.github.thxmasj.backend.identityprovider.TokenRequest.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.TokenRequest.svg)

`Authorization`:

![State diagram of an authorization: started, after the user's consent for some clients of metadata documents, the user authenticated, the code issued and redeemed, with refresh tokens which are refreshed or revoked, or refused or failed](images/com.github.thxmasj.backend.identityprovider.Authorization.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.Authorization.svg)

`Metadata document fetch`:

![State diagram of a metadata document fetch: the cached document used, or the document fetched, then fetched for the first time or again, refused or unavailable, or a host not allowed](images/com.github.thxmasj.backend.identityprovider.MetadataDocumentFetch.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.MetadataDocumentFetch.svg)

The entity types, with those of the [HTTP inbox](https://the-backend-project.github.io/backend/inbox/), and how they relate through triggers:

![ER diagram of the clients, token requests and authorizations, the requests of the inbox, and how they relate through triggers](images/com.github.thxmasj.backend.identityprovider.er.svg)

[Open the diagram in full size](images/com.github.thxmasj.backend.identityprovider.er.svg)

## Endpoints

| Endpoint | Description |
|---|---|
| `POST /token` | The [token endpoint](https://www.rfc-editor.org/rfc/rfc6749#section-3.2), where clients authenticated with HTTP Basic or a client assertion, and public clients named by `client_id` (see [Clients](#clients)), get tokens of the `client_credentials`, `authorization_code`, `refresh_token` and token exchange grants. See the token requests below. |
| `POST /clients` | Registers a client, e.g. `{"client_id": "orders", "scope": "orders:read orders:write"}`, with an optional `subject`, `grant_types`, `redirect_uris`, `token_endpoint_auth_method`, `jwks`, `claims`, `dpop_bound_access_tokens`, `resource`, `token_exchange_targets` and `default_resource` (see below). A member which is `null` is taken as absent, as many clients send every member they know. Without a `scope` the client has no scopes. Requires an access token with the scope `client-registration`, as a bearer token or by [DPoP](#dpop). Responds with the client's generated `client_secret`, which is shown only this once, unless the client authenticates with `private_key_jwt` or is public (`none`), and with its `subject`, `jwks`, `claims`, `dpop_bound_access_tokens`, `resource`, `token_exchange_targets` and `default_resource` if it has them. |
| `GET /authorize` | The [authorization endpoint](https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint), where users sign in to web apps and public clients, with an optional `idp_hint` naming the upstream provider (see [Several upstream providers](#several-upstream-providers)). Only if an upstream provider is configured. |
| `POST /authorize/consent` | Where the consent page of a client of a [Client ID Metadata Document](#client-id-metadata-documents) sends the user's answer, `decision=allow` or `deny`. Only with `CLIENT_ID_METADATA_DOCUMENTS=any`. |
| `GET /callback` | Where the upstream provider redirects users to after they signed in. Only if a single upstream provider is configured with `UPSTREAM_ISSUER`. |
| `GET /callback/<id>` | Where the upstream provider `<id>` of `UPSTREAMS` redirects users to after they signed in. |
| `GET /userinfo` | The [UserInfo endpoint](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo), with the access token of a user, as a bearer token or by [DPoP](#dpop). The token must be for the identity provider itself, without an `aud`: a token for a resource is refused (see [Resource indicators](#resource-indicators)). Only if an upstream provider is configured. |
| `GET /.well-known/jwks.json` | The public keys the tokens are signed with. |
| `GET /.well-known/oauth-authorization-server` | The [authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414), with `client_id_metadata_document_supported` if [Client ID Metadata Documents](#client-id-metadata-documents) are on. |
| `GET /.well-known/openid-configuration` | The [OpenID provider metadata](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata), the same as the authorization server metadata. Only if an upstream provider is configured. |
| `GET /health` | Responds 200 while the process is serving. |

A token request is a form, `application/x-www-form-urlencoded`, with the credentials of the client (see
[Clients](#clients)), and `client_id` if the client likes, which must then be the authenticated client's, or it is an
`invalid_request`. A public client has no credentials, and names itself by `client_id` (see
[Public clients](#public-clients)). With `grant_type=client_credentials` it takes an optional `scope`, the scopes of the client it wants,
which must be some of those of the client (`invalid_scope`), and without which the token gets all the scopes of the
client. An empty `scope` is an `invalid_scope`, not no scope. With `grant_type=authorization_code` it takes the `code`,
the `redirect_uri` the code was issued for, and the `code_verifier` if the authorization request had a PKCE challenge,
and only then: a verifier for a code issued without a challenge is an `invalid_grant`, as is a missing one (see
[Signing users in](#signing-users-in)). A `scope` is ignored, as the code has its scopes. With `grant_type=refresh_token`
it takes the `refresh_token`, and an optional `scope`, some of the scopes of the refresh token (see
[Refresh tokens](#refresh-tokens)). Each of them takes an optional `resource` (see
[Resource indicators](#resource-indicators)). With
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange` it takes a subject token and a target (see
[Token exchange](#token-exchange)). Other grant types are an `unsupported_grant_type`.

```http
POST /token HTTP/1.1
Authorization: Basic b3JkZXJzOi4uLg==
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=orders%3Aread
```

The response is the access token response of [RFC 6749 section 5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1),
with `Cache-Control: no-store`: the `access_token`, its `token_type`, `Bearer`, or `DPoP` for a token bound by [DPoP](#dpop), `expires_in`, the seconds it is valid
for, the `scope` it has, and for the `authorization_code` and `refresh_token` grants the `id_token` of the user too, and
the `refresh_token` of a client of the `refresh_token` grant. Errors are the error responses of RFC 6749 section 5.2
(see [Clients](#clients)).

```json
{"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 300, "scope": "orders:read"}
```

Access tokens are JWTs as profiled by [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068): of type `at+jwt`, signed with
RS256, and with the claims `iss`, `sub`, `client_id`, `scope`, `jti`, `iat`, `exp`, `aud`, the resource the token is for
(see [Resource indicators](#resource-indicators)), if it is for one, `act` for a token exchanged,
and the claims of the client (see [Claims of a client](#claims-of-a-client)). The [`AccessTokenSupplier`](https://the-backend-project.github.io/backend/http/#access-tokens-of-a-client) of the http-outbox module
gets tokens from the identity provider as from any other, with a secret or `private_key_jwt`, and bound by DPoP if it
is built so.

The `sub` of a token is the subject of its client, or the client id if the client has no subject. The `client_id` is
always the client id. A subject lets a client be known to a service by a value a client id can't hold, e.g.
`https://wallet.example.com/provider/example` or `merchantaggregator:6f1c2a9e-3b7d-4e58-9a0c-2d4b8e1f7a63`: any text of 1
to 255 characters, not blank and without control characters. Subjects are not required to be unique. A registration
with an invalid subject is refused with 400, like any other invalid registration:

```json
{"client_id": "example-wallet", "scope": "payments", "subject": "https://wallet.example.com/provider/example"}
```

```json
{
  "client_id": "example-wallet",
  "subject": "https://wallet.example.com/provider/example",
  "client_id_issued_at": 1794484429,
  "scope": "payments",
  "grant_types": ["client_credentials"],
  "token_endpoint_auth_method": "client_secret_basic",
  "client_secret": "...",
  "client_secret_expires_at": 0
}
```

The registration endpoint identifies the client of a bearer token by its `client_id` claim, so a client registers
other clients as its client id whatever its subject. The bootstrap client has no subject.

### Client assertions

A client of `private_key_jwt` registers its public keys, `jwks`, a [JWK
set](https://www.rfc-editor.org/rfc/rfc7517#section-5) of at most 10 public RSA keys of 2048 to 4096 bits, with a
public exponent of at most 32 bits, e.g. the usual 65537, or EC keys of the curve P-256, with unique key ids `kid` if
there are several, and with a `use` or `key_ops`, if any, that allows verifying signatures. The bounds keep verifying an
assertion quick, which anyone who knows the client id can make the token endpoint do. The client gets no secret, and a
registration with `jwks` and another method, or with a secret, is refused with 400. The identity provider doesn't fetch keys from a
`jwks_uri`, which is refused too, so it makes no requests to URLs that clients choose. A registered client can't be
changed, so a client rotates its keys by registering the next ones with the current ones, up to 10, and moving to them
when it likes, or else by registering under a new client id.

```json
{
  "client_id": "journal",
  "scope": "journal:read",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": {"keys": [{"kty": "RSA", "kid": "2026-12", "n": "...", "e": "AQAB"}]}
}
```

The client sends `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and the JWT as
`client_assertion` in the form, in place of the Authorization header, with `client_id` if it likes. The JWT is signed
with RS256, PS256 or ES256, by the key of its `kid`, and has the claims below. An assertion without a `kid` is verified
with each key of the client, and one with a `kid` no key of the client has with each key without a `kid`, as many
client libraries set a `kid` whatever the key was registered with. A key with an `alg` is used for that algorithm
only, which must fit its type: RS256 or PS256 for an RSA key, ES256 for an EC key. The JWT should have the explicit type
of [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070#section-4), `typ` `client-authentication+jwt`. One without a
`typ`, or with that of any JWT, `JWT`, is accepted too, as the RFC recommends, but one of another type, e.g. an access
token (`at+jwt`), is a JWT made for something else, and is refused.

| Claim | Value |
|---|---|
| `iss`, `sub` | The client id. |
| `aud` | The issuer, and nothing else. |
| `exp` | At most an hour after the assertion is used, and not before it. |
| `jti` | A unique id, of at most 200 characters. An assertion can be used once, also on another instance. |
| `iat`, `nbf` | Optional, and not after the assertion is used. |

The `aud` is the issuer alone, as [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070#section-4) requires of client
authentication, updating RFC 7523: an assertion for
the token endpoint, or for other audiences too, may have been made for another authorization server which gave this
one's token endpoint as its own, and be used here by that server. Most client libraries still set the token endpoint
as the audience by default, as RFC 7523 and OpenID Connect Core said they should, and are configured with the issuer
instead (as of December 2026):

| Client library | Audience by default | How to set the issuer as the audience |
|---|---|---|
| openid-client (Node.js) | The issuer | Nothing to do. |
| Nimbus OAuth 2.0 SDK | None | Pass the issuer as the `audience` of `PrivateKeyJWT`. |
| Spring Security | The token endpoint | `setJwtClientAssertionCustomizer` of `NimbusJwtClientAuthenticationParametersConverter`, setting the `audience` of the claims. |
| Authlib | The token endpoint | `PrivateKeyJWT(claims={"aud": issuer})`, and `headers={"typ": "client-authentication+jwt"}` for the explicit type. |
| MSAL Python | The token endpoint | `client_claims={"aud": issuer}` of `ConfidentialClientApplication`. |
| MSAL.NET | The token endpoint | `WithClientClaims` with all the claims and `mergeWithDefaultClaims: false`, or a signed assertion of your own by `WithClientAssertion`. |
| MSAL for Java and for Node.js | The token endpoint | A signed assertion of your own, by `ClientCredentialFactory.createFromCallback` or `clientAssertion`. |
| Duende IdentityModel | None | The assertion is signed by your `IClientAssertionService`, with the issuer as `Audience`. |

Microsoft Entra ID still requires the token endpoint as the audience, which is why the MSAL libraries keep it. An hour
fits the lifetimes of the libraries which make assertions valid for up to an hour, e.g. MSAL with 10 minutes and
Authlib with an hour. The identity provider allows the clocks to differ by 10 seconds. The `jti` is claimed by the
token request as an id event, as codes are, once the signature is verified and the client is found to be allowed the
grant, so an assertion used again is refused, also one whose token request was refused later for another reason than
the assertion, e.g. an `invalid_scope` or `invalid_grant`. One refused as `unauthorized_client` is not used up, in either grant. The
claims are kept for good, one for each token request with a client assertion, though one which has expired couldn't be
used again anyway. A refused assertion is a failed client authentication, a 400 `invalid_client` of severity `Warning`,
which tells the client nothing but that it failed, whatever is wrong with it. The event log has the reason, e.g. that
the assertion has expired, and an assertion used again is a `Client assertion reused` rather than a `Token refused`. A
request whose assertion is of no client, as it isn't a JWT or its `iss` and `sub` aren't the same client id, is answered
at once and not stored, as one without credentials.

The metadata has the methods in `token_endpoint_auth_methods_supported` and the algorithms in
`token_endpoint_auth_signing_alg_values_supported`.

### DPoP

A client can bind its access tokens to a key of its own by [DPoP](https://www.rfc-editor.org/rfc/rfc9449), so that a
token is of no use to whoever steals it without the key. It sends a token request with a DPoP proof, a JWT signed with
the key for that request, in the `DPoP` header, in either grant and with either method of client authentication:

```http
POST /token HTTP/1.1
Authorization: Basic b3JkZXJzOi4uLg==
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Li4ufX0...

grant_type=client_credentials&scope=orders%3Aread
```

The response has the `token_type` `DPoP`, and the access token has the thumbprint of the key,
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), as its `cnf.jkt`, which binds it to the key:

```json
{"access_token": "eyJ...", "token_type": "DPoP", "expires_in": 300, "scope": "orders:read"}
```

```json
{
  "iss": "https://idp.example.com",
  "sub": "orders",
  "client_id": "orders",
  "scope": "orders:read",
  "jti": "01a2758b-c461-7258-be65-7c5401dd252a",
  "iat": 1797235200,
  "exp": 1797235500,
  "cnf": {"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
}
```

The client then sends the token as `Authorization: DPoP <token>`, with a new proof for each request. A service verifies
the token and the proof with `HttpInbox.dpopToken`, which takes only bound tokens, or `HttpInbox.accessToken`, which
takes either kind (see [DPoP-bound access tokens](https://the-backend-project.github.io/backend/http/#dpop-bound-access-tokens)). The registration and UserInfo
endpoints take either kind, but a bound token only with a proof.

The identity provider verifies the proof of a token request as a service verifies the proof of a request with a token,
except that there is no token to check the `ath` of. Its base URL is the issuer, so the `htu` of the proof is the
issuer with `/token`, e.g. `https://idp.example.com/token`, whatever URL the identity provider sees behind a proxy.

A client registered with `"dpop_bound_access_tokens": true` must send a proof with every token request.

The refresh token of a public client which redeemed its code with a proof is bound to the key of the proof, as are
the refresh tokens which follow it, [RFC 9449 section 5](https://www.rfc-editor.org/rfc/rfc9449#section-5): a refresh
with it needs a proof by the same key. One of a confidential client isn't bound, as it is bound to the client by its
client authentication, so the client may change its key. The access tokens of a refresh are bound to the key of its
proof, if it has one, as those of any token request (see [Refresh tokens](#refresh-tokens)). A bound refresh token
used before revokes the refresh tokens of its sign-in only with a proof of their key.

A proof is used once: the token request claims the thumbprint of its key and its `jti` as an id event of
`CredentialIds`, once the client is found to be allowed the grant, as client assertions are, and before the scope or
the code is checked, so that a request with a proof used before doesn't use up its code. A token request with a
proof which is invalid, of a client which must send one but didn't, or with several `DPoP` headers, is refused as a
`Token refused` with 400 `invalid_dpop_proof` and the description `The DPoP proof is invalid`, or `The client must send
a DPoP proof`. The event log has the reason, e.g. that the proof has expired, which the client isn't told. A proof used
again is refused the same way, as a `DPoP proof reused` of severity `Warning`, as it may have been stolen.

The metadata has the algorithms of the proofs, RS256, PS256 and ES256, in `dpop_signing_alg_values_supported`.
Server-provided nonces aren't supported (see [Gaps](#gaps)).

### Claims of a client

A service often needs to know more about a caller than its client id, e.g. the organisation behind it or, for a
cross-border service, its country. A client can be registered with claims of its own, `claims`, a JSON object which
goes into the access tokens of its client credentials grant as it is:

```json
{"client_id": "lab-se", "scope": "results:write", "claims": {"country": "SE", "organisation": {"id": "5560000000"}}}
```

The claims the identity provider sets itself, or which would make a token say something about how it was issued which
isn't so, can't be claims of a client, and a registration with them is refused with 400: `iss`, `sub`, `aud`, `exp`,
`nbf`, `iat`, `jti`, `client_id`, `scope`, `auth_time`, `acr`, `amr`, `cnf`, `act`, `may_act`, `nonce`, `azp`,
`at_hash`, `c_hash` and `sid`, the claims a service may grant access by, `scp`, `roles`, `groups` and `entitlements`
([RFC 9068 section 2.2.3.1](https://www.rfc-editor.org/rfc/rfc9068#section-2.2.3.1)) and `authorization_details`
([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396#section-9.1)), as what a client may do is told by
its scopes, and the standard claims of a user, e.g. `name`, `email`, `email_verified` and `preferred_username` ([OpenID
Connect Core section 5.1](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims)), as a token of a client
is not one of a user. The claims are at most 2000 bytes as JSON in UTF-8, so the tokens stay a size HTTP headers hold. The
access tokens of users signed in to the client don't have them, as they are about the user, not the client. Unlike
`subject`, which a service identifies the caller by, claims describe the caller, and a service reads them from the
verified token as any other claim.

### Resource indicators

A token request may name the service the token is for by its resource, `resource`, as in
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707): the resource of a client (see [Clients](#clients)), an absolute URI
without a fragment of at most 1000 ASCII characters. The token's `aud` is then the resource, so that the service
accepts only the tokens for it. Resources are normalized where they are registered and where they are asked for, as
the MCP authorization spec asks of the canonical URI of a server, with `Resources.normalized` of the backend's
http-inbox: the scheme and the host are lower case, a default port is dropped, also when written with leading zeros
(`:0443`), and so are trailing slashes, so that `HTTPS://MCP.example.com:443/mcp/` is `https://mcp.example.com/mcp`,
also for a host name with an underscore, as many service names in Docker have, e.g. `http://orders_api/mcp`.
An empty query is dropped too, as the same as none. The rest of the path and the query are compared as they are. A
URI whose normalized form is no URI, such as `x:/`, is no resource. A token request names one resource at most, as a
token has one audience, and a resource which is invalid or of no client is refused with `invalid_target`. The
parameter `audience` is only for a [token exchange](#token-exchange): a token request of another grant that has it is
refused with `invalid_request`, rather than given a token for another audience, and so is an authorization request
that has it.

The `aud` of a token is its resource normalized. `AccessTokenVerifier` of the backend normalizes its configured
audience and the `aud` of a token the same way before comparing them, so a service configured with
`https://orders.example.com/` accepts the tokens for `https://orders.example.com`.

A token request without a resource gets a token for the `default_resource` of its client, if it has one (see
[Clients](#clients)), unless it asks for the scope `client-registration` alone, or asks for no scope and has no other,
so that a registrar with a default resource still gets tokens for registering clients. A request for `client-registration` with other scopes gets a token
for the default resource, and is refused with `invalid_scope`, as a token for a resource never has that scope. Otherwise the token is for the identity provider itself, its UserInfo
endpoint and client registration, and has no `aud`. These accept only tokens without an `aud`: a token for a resource is
for that service alone, as RFC 8707 and RFC 9068 expect, and is refused there with 401, as an invalid token, whatever its scopes.
So a web app with a resource, or a default resource, doesn't call the UserInfo endpoint with its access token, but reads
the claims of the user from the ID token, which has the same ones. A deployment which set `TOKEN_AUDIENCE`, the `aud` of every token for
no resource before there were resources, gives the clients its value as their `default_resource` instead, and registers
the service it named as a client with that resource, as startup refuses `TOKEN_AUDIENCE`.

The client credentials grant takes `resource` at the token endpoint. The authorization code grant takes it on the
authorization request, where an invalid or unknown one is told the web app with `invalid_target`, and the code
redemption may give it again, the same one, or it is refused with `invalid_target` and the code is used up. An
authorization request without a resource is for the `default_resource` of the web app, if it has one. The ID
token is for the client, whatever the resource. Any client may get a token for any resource, with its own scopes: a
resource only says which service the token is for, not what the client may do there. The scope `client-registration`
is the exception: it is for the identity provider alone, and the service could register clients with it, so a token
for a resource is issued without it, and asking for it with a resource is refused with `invalid_scope`.

An MCP server is registered with its URL as its resource, and the MCP clients, which send the URL as `resource`, as the
[MCP authorization spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) requires, get
tokens for it:

```json
{"client_id": "mcp-server", "resource": "https://mcp.example.com/mcp", "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"], "token_exchange_targets": ["https://orders.example.com"]}
```

### Token exchange

A service that a token was sent to, such as an MCP server, may exchange it for a token for another service, the target,
by the token exchange grant of [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), rather than pass the token on, which
the MCP authorization spec forbids. The service is a client with the grant
`urn:ietf:params:oauth:grant-type:token-exchange`, and the targets it may exchange tokens for, `token_exchange_targets`,
which the grant requires: services by their resources, absolute URIs normalized as resources are, or clients by their
client ids. A resource needn't be that of a client, so the services behind an MCP server, e.g. the APIs it calls, need
no registration: whoever registers the MCP server names them. A client can also be named by its resource. The token
request, authenticated as any other, has:

- `subject_token`: an access token the identity provider issued, which must be valid and have the resource or client id
  of the client in its `aud`, so that a service only exchanges the tokens sent to it.
- `subject_token_type`: `urn:ietf:params:oauth:token-type:access_token`, the only type supported.
- The target, as `resource`, its resource, or `audience`, its resource or client id, one of the two. A target which is
  not one of the client's `token_exchange_targets`, or a client id of no client, is refused with `invalid_target`.
- `scope`, optionally: some of the scopes of the subject token, or it is refused with `invalid_scope`. Without it, the
  token gets all of them. The scope `client-registration` is never exchanged, as a client registers clients as itself:
  it is left out of a token without `scope`, and asking for it is an `invalid_scope`, as is exchanging a subject token
  of that scope alone.
- `requested_token_type`, optionally, which can only be `urn:ietf:params:oauth:token-type:access_token`.

```http
POST /token HTTP/1.1
Authorization: Basic bWNwLXNlcnZlcjouLi4=
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=eyJ...&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&resource=https%3A%2F%2Forders.example.com
```

The token is of the `sub` of the subject token, for the client which exchanged it, its `client_id`, with the target as
its `aud`, the resource of the target, normalized, or else the client id of a client without one, and the claims of the client of the subject token, if any.
It expires with the subject token at the latest. Its `act`, the actor of [RFC 8693 section
4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1), names the client which exchanged it by its `sub`, with the
`act` of the subject token, if it was exchanged before, inside, so that the target, and its event log, sees which
services the request came through. A token has 5 actors at most, so a subject token with 5 is refused with
`invalid_request`, which keeps a chain of exchanges, e.g. of two services exchanging a token back and forth, from
growing the token without bound:

```json
{"sub": "upstream-ada", "client_id": "mcp-server", "aud": "https://orders.example.com", "scope": "openid email", "act": {"sub": "mcp-server"}, "...": "..."}
```

The response is the access token response, with `issued_token_type`, `urn:ietf:params:oauth:token-type:access_token`.
A token exchange with a [DPoP](#dpop) proof gets a token bound to its key, so that the target can require DPoP of the
service too. A subject token bound by DPoP can only be exchanged with a proof, so that the token on behalf of the
client is bound too, to the key of the service, as the service can't make a proof with the key of the client it got
the token from. Without one the exchange is refused with `invalid_dpop_proof`. A subject token which is invalid or has
expired is refused with `invalid_grant`, the error of RFC 6749 section 5.2 for a grant which is "invalid, expired,
revoked", with the description `The subject token is invalid` and the reason in the event log only, after the client
is authenticated: that the token has expired, if it is otherwise a valid access token of the identity provider, or else
that it is not one. RFC 8693 section 2.2.2 says `invalid_request`, which the identity provider keeps for the requests
it refuses by its policy, which a new subject token wouldn't change: a subject token which wasn't issued for the
client, one with 5 actors, or a request without the subject token or the target, or with an actor token,
`actor_token`, which isn't supported. So a client exchanging tokens, e.g. an MCP server, can tell a subject token
that a new one replaces, for which it may ask its own client, from a refusal of policy, which is a fault of the
configuration. Other authorization servers answer refusals of policy with `invalid_grant` too, so the distinction
holds with the identity provider only. The token exchanged is not one of a user at the
UserInfo endpoint, which refuses it as it does a token of a client.

## Signing users in

A web app signs users in with the identity provider as with any OpenID Connect provider, configured with the issuer
URL, its client id and secret, and the scopes `openid email profile`. Its OpenID Connect library finds the endpoints
by [discovery](https://openid.net/specs/openid-connect-discovery-1_0.html), e.g. with Spring Security:

```yaml
spring.security.oauth2.client:
  provider.idp.issuer-uri: https://idp.example.com
  registration.idp:
    client-id: webapp
    client-secret: ...
    scope: openid, email, profile
```

The flow is the [authorization code flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth), with
the web app as a confidential client, or with a native app or MCP client as a public client, which must use PKCE (see
[Public clients](#public-clients)):

1. The web app redirects the user to `GET /authorize` with `response_type=code`, its `client_id` and `redirect_uri`,
   a `scope` with `openid`, and `state` and `nonce`. A PKCE challenge, `code_challenge` with
   `code_challenge_method=S256`, is allowed, and required of a public client, and then its verifier is required at
   the token endpoint. So is a
   `resource`, the service the access token is for (see [Resource indicators](#resource-indicators)), which the code
   redemption may repeat or leave out, but not change.
2. The identity provider checks the request, and redirects the user to the upstream provider to sign in, the one
   `idp_hint` names or the only one, or shows the user a page to choose one of several on (see
   [Several upstream providers](#several-upstream-providers)). A request with
   an unknown client or a redirect URI the client has not registered is answered with an error page, as the web app
   can't be redirected to. Other errors are told the web app at its redirect URI, with `error` and `state`, e.g.
   `invalid_scope` for a scope without `openid`, or `login_required` for `prompt=none`, as the identity provider keeps
   no session to sign users in without asking.
3. The upstream provider redirects the user back to its callback, `GET /callback`, or `GET /callback/<id>` of one of
   several, where the identity provider redeems the upstream
   provider's code by an at-most-once outbox request, so it is never redeemed twice, also if the transition is
   calculated again, and verifies its ID token against the nonce of the sign-in. The user is redirected to the web app with a `code` and the `state`, or
   with `access_denied` if the user cancelled.
4. The web app redeems the code at `POST /token` with `grant_type=authorization_code`, authenticated with HTTP Basic or
   a client assertion as for the client credentials grant, or a public client with its `client_id` alone. A code is valid for 60 seconds, for the client and redirect
   URI it was issued for, and can be redeemed once: any attempt to redeem it uses it up, also one refused for a wrong
   code verifier. A client with a wrong secret or client assertion is refused before the code is redeemed, and so is a
   code issued to another client, so that no client, public ones included, can use up the codes of others. Refused codes
   are `invalid_grant`, and a code of another client is told as one that is invalid or used, so that naming a public
   client doesn't tell a live code from a dead one. A code redeemed with a refresh token and redeemed again by its
   client, with its redirect URI, its code verifier, and a proof of the key of the refresh tokens if they are bound,
   revokes the refresh tokens issued for it, as one of the two redeeming it may have stolen it,
   [RFC 6749 section 4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) (see
   [Refresh tokens](#refresh-tokens)).
5. The token response has an access token and an ID token, and a refresh token for a client of the `refresh_token`
   grant (see [Refresh tokens](#refresh-tokens)). The web app verifies the ID token with the keys of `jwks_uri`, and
   can call `GET /userinfo` with the access token.

Of the scopes requested, the identity provider grants `openid`, `email` and `profile`, and ignores others. The ID
token is a JWT of type `JWT`, signed with RS256, with the claims `iss`, `sub`, `aud` (the client id), `exp`, `iat`,
`auth_time`, `nonce` if the request had one, `email` and `email_verified` with the scope `email`, and `name` with the
scope `profile`. The UserInfo endpoint responds with `sub` and the same `email`, `email_verified` and `name`. The access
token is that of the client credentials grant, with the scopes granted. It is valid at the UserInfo endpoint if it is for
no resource, or else only at the service of its resource.

The claims of the user are those of the upstream provider's ID token: `sub`, `email`, `email_verified` and `name`.
The `sub` of the user is the `sub` at the upstream provider, or with several, `<id>|<sub>` (see
[Several upstream providers](#several-upstream-providers)), and `email_verified` is `false` unless the upstream
provider says otherwise, with the boolean `true` or the string `"true"`, as Apple, for example, may send it. A claim
of an unexpected type doesn't fail the sign-in: an `email` or `name` that isn't a string is left out, and an
`email_verified` that is neither is `false`. Microsoft Entra ID, for example, gives `email` only as an
[optional claim](https://learn.microsoft.com/entra/identity-platform/optional-claims), and never `email_verified`.

The identity provider is a confidential client of the upstream provider, with the redirect URI `<ISSUER>/callback`
registered there, or `<ISSUER>/callback/<id>` for one of several (see [Configuration](#configuration)). The upstream
provider must support PKCE with S256. The sign-in is bound to the browser it was started in by a cookie, which holds
the secret its PKCE verifier and nonce are derived from, and which is sent to the callback of the provider chosen only,
for 10 minutes.

The client of the upstream provider is the [`OpenIdConnectClient`](https://the-backend-project.github.io/backend/http/#signing-users-in-with-openid-connect)
of `http-inbox`, which fetches the keys of the upstream provider again when it signs an ID token with a new key, at most
every 30 seconds.

### Refresh tokens

A client registered with the grant types `authorization_code` and `refresh_token` gets a refresh token with the tokens
of each code redemption, so that it can get new tokens for the user when its access token expires, without sending the
user through the sign-in again, as MCP clients expect of the
[MCP authorization spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization). It needs no
scope `offline_access`, which isn't supported, as MCP clients don't usually ask for it: the grant type of the client
decides. A client without the grant gets no refresh token, and its refreshes are refused with `unauthorized_client`:

```json
{"client_id": "webapp", "grant_types": ["authorization_code", "refresh_token"], "redirect_uris": ["https://app.example.com/login/oauth2/code/idp"]}
```

The client refreshes at `POST /token` with `grant_type=refresh_token` and the `refresh_token`, authenticated as for the
code, or a public client with its `client_id` alone:

```http
POST /token HTTP/1.1
Authorization: Basic d2ViYXBwOi4uLg==
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=...
```

```json
{"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 300, "scope": "openid email profile", "refresh_token": "...", "id_token": "eyJ..."}
```

- **Rotation:** each refresh issues a new refresh token, and uses up the one it was made with, as
  [RFC 9700 section 4.14.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2) and OAuth 2.1 section 4.3.1 have it.
  A refresh token used again, which its client doesn't do, means that one of the two holding it is not the client: the
  refresh is a `Refresh token reused` of severity `Warning`, and all the refresh tokens of the sign-in, the latest
  included, are revoked from then on. So is a refresh token used twice at the same time. A refresh token bound to a
  key revokes them only with a proof of the key, as it is no use without it: anyone else who has one used before, e.g.
  from a log, can't sign the user out with it. The code they were issued for, redeemed again by the client, revokes
  them too, a `Code reused` of severity `Warning`, so that a code stolen and redeemed first doesn't give the thief
  refresh tokens that outlive the client's notice. It revokes them only if it is redeemed as it would have been
  granted, but for its age: with the redirect URI and the code verifier of the authorization request, and with a proof
  of the key of the refresh tokens if they are bound, so that a used code alone, e.g. from the browser's history,
  can't sign the user out. A code redeemed again by another client revokes nothing, as for a refresh token.
- **The tokens:** an access token as of the code, with the scopes of the refresh token, or the `scope` requested, which
  must be some of them (`invalid_scope`), and an ID token, without a `nonce` and with the `auth_time` of the sign-in,
  [OpenID Connect Core section 12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse), with
  the claims of the user as at the sign-in. A narrower `scope` narrows the access token and the ID token only: the next
  refresh token keeps all the scopes, RFC 6749 section 6. A `resource` must be that of the authorization request, as
  for the code (`invalid_target`). The UserInfo endpoint accepts the new access token.
- **Lifetime:** the refresh tokens of a sign-in can be used for `REFRESH_TOKEN_LIFETIME_SECONDS` since the user signed
  in, a day by default, however often they are refreshed, and each one for `REFRESH_TOKEN_IDLE_SECONDS` after it was
  issued, if that is set, so that a client which stops refreshing loses the sign-in sooner (see
  [Configuration](#configuration)).
- **DPoP:** the refresh tokens of a public client which redeemed its code with a DPoP proof are bound to its key (see
  [DPoP](#dpop)).
- **Refusals:** a refresh token which is unknown, used up, revoked, expired, of another client, or bound to another key
  is refused with `invalid_grant` and the description `The refresh token is invalid or revoked`, which tells no one
  which it is. The event log has the reason. Only a refresh token used again revokes the others: one of another client,
  one expired, one without the proof of its key or with that of another, and a refresh refused for its `scope` or
  `resource` don't use it up, so that no client, public ones included, can use up the refresh tokens of another, and a
  stolen refresh token bound to a key can't be used up without it. A missing proof of a refresh token bound to a key is
  an `invalid_dpop_proof`.

The event log has the hash of each refresh token issued, as of a code, and the token only in the response, which it
masks. A refresh doesn't ask the upstream provider again, so a user disabled there keeps getting tokens until the
lifetime of the sign-in's refresh tokens has passed (see [Gaps](#gaps)).

### Several upstream providers

With `UPSTREAMS`, users choose one of several upstream providers to sign in with, e.g. *Sign in with Microsoft* or
*Sign in with Google*. Each has an id, e.g. `google`, which is part of the names of its settings, the path of its
callback and the subjects of its users, and a name shown to users (see [Configuration](#configuration)).

A web app chooses the provider with `idp_hint`, e.g. `idp_hint=google`, so that it can show buttons of its own. An
`idp_hint` which isn't the id of one of the providers is told the web app as `invalid_request`. A single provider of
`UPSTREAM_ISSUER` has no id, and ignores `idp_hint`, as before there could be several. Without `idp_hint`, a user of several providers is shown a page with a
button for each, which sends the request again with the provider's `idp_hint`. The page is answered at once, and not
stored, as the request isn't yet one of a provider, and other sites may not frame it. With a single provider, the user
goes straight to it, as before.

The `sub` of a user is the provider's id and the `sub` at the provider, `<id>|<sub>`, e.g. `google|1098…`, so that the
subjects are unique across the providers, as two providers may give the same `sub` to different users. A user who signs
in with another provider is another user, with another `sub` (see [Gaps](#gaps)). The ids are therefore permanent:
the users of a provider whose id changes get new subjects. A `sub` may be 255 characters at most (OpenID Connect Core
section 2), so a user whose `<id>|<sub>` is longer isn't signed in, and the web app is told `server_error`: with an
upstream provider whose subjects are long, choose a short id. One provider may keep the `sub` at the provider as it is,
with `UPSTREAM_<ID>_KEEP_SUBJECTS=true`, so that an identity provider of a single provider of `UPSTREAM_ISSUER` can add
others and keep the subjects of its users. A user to whom it gives a `sub` starting with the id of another provider and
`|`, the subject of a user of that provider, isn't signed in, and the web app is told `access_denied`: an Auth0 tenant,
for one, gives its users subjects such as `apple|…` and `auth0|…`, which beside providers with the ids `apple` or
`auth0` would be two users with the same `sub`. That refuses the sign-ins from when the other provider is added, but a
user who signed in as `apple|abc` before still has that subject in the web apps, which the user `abc` of `apple` would
then get too, as the identity provider keeps no list of its users. So choose ids which have never been the start of
the subjects it gave. The identity provider warns about this when it starts with a provider keeping the subjects beside
others.

Each provider redirects users to a callback of its own, `/callback/<id>`. A user brought back to the callback of
another provider than the sign-in was started with, e.g. by an attacker mixing up the providers to get a code redeemed
at the wrong one, is refused, and the code isn't redeemed. The cookie of a sign-in is named after the provider chosen,
`idp_authorization_<id>_<authorization>`, and sent to its callback only, and the callback of a provider reads only the
cookie named after it, so such a user is refused as at the callback of a sign-in started in another browser, even if
the browser sends the cookie there. And the `Upstream sign-in` of a callback looks up the provider the authorization
chose, before it redeems the code, and refuses one of another provider, even with a cookie planted in the browser
under the name of the other provider's.

## Backoffice

The [backoffice](https://the-backend-project.github.io/backend/backoffice/) of the identity provider, the module `backoffice`, is an application of
its own, in which users look up the clients, authorizations and token requests, with the inbox requests which made
them. It reads the schema of the identity provider, `identity_provider`, with a role which may only read it, and keeps
its sessions in a schema of its own, `identity_provider_backoffice`. As the identity provider is public, its backoffice
can be deployed where only its users reach it.

It signs its users in with the identity provider, which signs them in with the upstream provider. Import a client for
it with the grant type `authorization_code` and the redirect URI `<backoffice URL>/backoffice/callback` (see
[Imported clients](#imported-clients)), and set `BACKOFFICE_ISSUER` of the backoffice to the issuer,
`BACKOFFICE_CLIENT_ID` and `BACKOFFICE_CLIENT_SECRET` to the client, and `BACKOFFICE_CLAIM` to `email` and
`BACKOFFICE_CLAIM_VALUES` to the email addresses of its users. The ID tokens of the identity provider have the email
address of the user if the scope `email` is granted. The identity provider passes on the address the upstream provider
gives, so permitting users by it relies on the upstream provider verifying the addresses and not letting users choose
them, as with the work accounts of an organisation in Microsoft Entra ID. With
[several upstream providers](#several-upstream-providers), it relies on every one of them, so permit users by their
`sub` instead, which has the id of their provider. The identity provider passes on no roles or
groups to permit users by instead (see [Which claim to permit users by](https://the-backend-project.github.io/backend/backoffice/#which-claim-to-permit-users-by)).

## Credentials

Every request of the identity provider is an inbox request, with no filter in front of the inbox. The HTTP inbox stores
the requests and responses in the event log, and keeps credentials out of it: the headers with credentials, e.g.
`Authorization`, `Cookie` and `Set-Cookie`, are masked in every request and response stored, and each inbox request
masks what else of its requests and responses has a credential (see [masking in an HTTP inbox](https://the-backend-project.github.io/backend/http/#masking-in-an-inbox)). The credentials are
only in the session of a request, where its content parser, the transitions and its response creator handle them:

- The content parser of the token endpoint parses its form with its Basic credentials or client assertion, or the
  `client_id` of a public client, as the requests answered at once do to find those which aren't authenticated. It takes the client id and the hash of the
  secret from the credentials, which the state machine compares with that of the client, and chooses the event that
  begins the token request by its grant type: `Token requested` for the client credentials grant, `Code redemption
  requested` for the authorization code grant, `Token exchange requested` for the token exchange grant, or `Token
  refused` for a request which is invalid. A request not authenticated by HTTP Basic or a client assertion, and
  without the `client_id` of a public client, is answered at once, and not stored (see below). One with a `client_id`
  is stored as a token request, which refuses it as a failed client authentication unless the client is public. A secret the client wrongly put in the form is masked in the request
  stored.
- The content parser checks the claims of a client assertion, and passes the assertion on to the token request as the
  input of its event, which is not stored. The transition verifies its signature with the public keys of the client,
  and the event log has the client id and `jti` it claims. The assertion is masked in the request stored.
- The content parser verifies the DPoP proof of a token request, and passes on the thumbprint of its key and its
  `jti`, which the event log has. The `DPoP` header is masked in every request stored.
- The content parser verifies the subject token of a token exchange, and passes on its claims, which the event log
  has. The subject token, and an actor token sent by mistake, are masked in the request stored.
- The state machine issues the claims of a token, which the response creator of the token endpoint signs. The response
  is masked in the event log, and the signing keys are never seen by the transitions.
- The authorizer of a registration verifies its access token, and its DPoP proof if it has one, and its content parser generates the secret of the new
  client and gives the registration its hash. The secret is only passed on in the session to the response, which is masked.
- The code for the client is generated when the ID token of the upstream provider is verified, and only its hash is
  stored, as the id of the authorization. The code is in the redirect to the client, whose `Location` is masked. At the token
  endpoint the code and the code verifier are replaced by their hashes, and are masked in the request stored. The
  SHA-256 hash of the code verifier is its PKCE challenge, which the state machine compares with that of the request.
- The secret of a sign-in with the upstream provider is generated by the response creator of the authorization
  request, and kept in a cookie. The `Upstream sign-in` of the callback stores the nonce derived from it, and has the
  code of the upstream provider redeemed with it by an at-most-once outbox request. It verifies the ID token of the
  response against the nonce, and passes on the claims of the user. The upstream provider's code is masked in the
  request stored and in the token request, its tokens in the response, and the client secret of the identity provider
  there and the secret of the cookie never reach an event.
- The consent page of a client of a [Client ID Metadata Document](#client-id-metadata-documents) has a token generated by
  the authorization, which stores only its hash, in `Consent requested`, and passes the token on in the reply, which is
  not stored. The token is also in a cookie sent with the answer only, and only from the identity provider's own pages
  (`SameSite=Strict`), which is left to expire with the sign-in rather than cleared by the answer, so that an answer
  sent again, e.g. by a second click once the first was answered, is still the browser's. An answer whose token doesn't
  match the cookie is answered at once with an error page, so that
  another site can't answer for the user, and a link can't skip the page, and one whose token isn't that of the page
  shown, by its hash, e.g. made up with a cookie to match by someone who knows the authorization, is refused with
  `Consent answer refused`, a warning, and leaves the authorization waiting for the user. The token is masked in the
  response of the authorization request, whose body the event log masks, and in the answer stored, as the cookie is.
- The authorizer of the UserInfo endpoint verifies the access token, and its DPoP proof if it has one, and its `jti` is the entity id of the token
  request with the claims of the user.

The registrations of the identity provider itself, of the bootstrap client and the imported clients, are requests with
an `X-Idp-Internal` header with a key generated by the process, which the event log masks, and which no other request
can know. The event log therefore holds the hashes of secrets and codes, the claims of tokens and of the users who
signed in, but never a secret, a code, a token, a client assertion or a DPoP proof. Secrets and codes are 256 random bits, so a fast
hash (SHA-256) is enough: slow hashes only protect secrets that can be guessed.

The requests answered at once are not stored: the health check, the public keys and the metadata, which don't change
with the requests, a registration or a UserInfo request without an access token, or with several `Authorization`
headers, which is answered with 400 `invalid_request` (RFC 6750 section 3.1), an authorization request which can't be
redirected to its client, and the requests of unknown paths or methods, which are answered with 404 and 405.
Following the [strategy of not storing requests which aren't authenticated](https://the-backend-project.github.io/backend/inbox/#requests-which-arent-authenticated),
a request to the token endpoint without client authentication by HTTP Basic or a client assertion of a client, and
without a `client_id` in its form, as a public client names itself by, with several `Authorization` headers, or whose body isn't a form, is answered at once with the error response of RFC 6749,
401 `invalid_client`, 400 `invalid_client` for a client assertion of no client, or 400 `invalid_request`, and not
stored. A request with Basic credentials, a client assertion or a `client_id` which is refused, e.g. for a wrong secret, an assertion
signed with another key, a grant type it may not use or a secret in its form too, is stored as a token request refused
with `Token refused`, with `Client assertion reused` for an assertion used before, or with `DPoP proof reused` for
a DPoP proof used before, without its credentials, as is one
with an access token which its authorizer refuses.

### Imported clients

Clients moved from another identity provider keep their secrets, which may be guessable and are known here only by
their BCrypt hashes, e.g. of Spring Security's `BCryptPasswordEncoder`. The clients are declared in the configuration
(see `CLIENTS_FILE` below), and are registered at startup unless their client ids are taken. The token endpoint keeps
their BCrypt hashes in memory, and verifies the secret of an imported client against its BCrypt hash:

- A matching secret is passed on as the SHA-256 hash of the BCrypt hash, which is what the client is registered with.
- A secret which does not match is passed on as a hash that matches no client, also when the secret is the BCrypt hash
  itself.

The state machine thus compares hashes as for any other client, and neither the secrets nor their BCrypt hashes enter
the event log. The responses to an unknown client and a wrong secret are the same, but a wrong secret of an imported
client takes the time of BCrypt to refuse, which tells that the client id is that of an imported client. Imported
clients are registered by `(import)`, which is no client id.

## Running

Requires Docker (or Podman) with Compose. The images are built from the jars that Maven builds, which needs a token
for GitHub Packages (see the [README](../README.md#building)). From the repository root:

```shell
mvn package -DskipTests
docker compose build migrate
export SIGNING_KEYS=$(docker run --rm identity-provider-api generate-key)
docker compose up
```

Compose starts a SQL Server database, provisions a database and login for the identity provider, runs the schema
migration as a one-off process, and then starts the identity provider on port 8080 with a bootstrap client:

```shell
curl -u admin:A_local_bootstrap_secret_of_32_characters -d grant_type=client_credentials localhost:8080/token
```

Compose also runs the [backoffice](#backoffice), at http://localhost:8081/backoffice/, with a login and role of its
own and an imported client of its own. Build its image with `docker compose build migrate backoffice-migrate`. Users
sign in to it with an upstream provider, so add `UPSTREAM_ISSUER`, `UPSTREAM_CLIENT_ID` and `UPSTREAM_CLIENT_SECRET`
to the environment of `api`, and set `BACKOFFICE_USERS` to the email addresses of the users, separated by commas.
Without an upstream provider, the backoffice tells that the identity provider can't be reached. The backoffice shares
the network of the identity provider, so the identity provider is at `localhost:8080` for both the browser and the
backoffice, which the issuer must be.

Like the [hello world demo](https://the-backend-project.github.io/backend/hello-world/), the image holds a native executable built with GraalVM, in an image built from
`scratch`. It can also be built alone, from the repository root:

```shell
docker build -f api/Dockerfile -t identity-provider-api .
```

To run the identity provider in Azure, see
[deploy-azure](https://github.com/the-backend-project/deploy-azure#deploying-the-identity-provider), which deploys it as
[Deploying the applications](https://the-backend-project.github.io/backend/deployment/) describes, from the image a release of this repository publishes, `ghcr.io/the-backend-project/identity-provider-api:<version>`
(see [Releasing](../README.md#releasing)), or one built locally.

The identity provider's own reachability metadata, in the module `identity-provider-api`, registers its records, which Jackson reads the components of, and
the constructors the JSON parser of Nimbus JOSE + JWT creates collections with. Check it as described for the
[demo](https://the-backend-project.github.io/backend/hello-world/#reachability-metadata).

### Configuration

The identity provider is configured by environment variables:

| Variable | Description |
|---|---|
| `ISSUER` | Required to serve. The URL the identity provider is reached at, which is the `iss` of its tokens, e.g. `https://idp.example.com`. |
| `SIGNING_KEYS` | Required to serve. A JWK set with private RSA keys with key ids. The first key signs, and the public keys of all are published. To rotate, add the new key last, wait for the services to have fetched it, then move it first, and remove the old key once its tokens have expired. Services verifying the tokens with `AccessTokenVerifier.fetchingKeys` fetch the keys again in the background when they see a token signed with a key they don't know, at most every 30 seconds, and refuse that token, so publishing the key before signing with it avoids refused tokens. |
| `TOKEN_LIFETIME_SECONDS` | How long the tokens are valid, access tokens and ID tokens. Default 300. |
| `REFRESH_TOKEN_LIFETIME_SECONDS` | How long the refresh tokens of a sign-in can be used, since the user signed in, however often they are refreshed (see [Refresh tokens](#refresh-tokens)). Default 86400, a day. |
| `REFRESH_TOKEN_IDLE_SECONDS` | How long a refresh token can be used after it was issued, so that a client which stops refreshing loses the sign-in sooner. At most `REFRESH_TOKEN_LIFETIME_SECONDS`. Default none: as long as the refresh tokens of its sign-in. |
| `TOKEN_AUDIENCE` | No longer supported, and startup fails if it is set: give the clients a `default_resource` instead (see [Resource indicators](#resource-indicators)). |
| `BOOTSTRAP_CLIENT_ID`, `BOOTSTRAP_CLIENT_SECRET` | A client registered at startup with the scope `client-registration`, so the first clients can be registered. The secret must have at least 32 characters. If the client id is taken, e.g. by an earlier start, the registered client is kept as is. |
| `CLIENTS_FILE` | The path of a JSON file with clients to import at startup, see [Imported clients](#imported-clients) and below. |
| `CLIENTS` | The JSON of `CLIENTS_FILE` itself, for when that is easier to provide. At most one of the two may be set. |
| `UPSTREAM_ISSUER`, `UPSTREAM_CLIENT_ID`, `UPSTREAM_CLIENT_SECRET` | A single upstream OpenID Connect provider users sign in with, e.g. `https://login.microsoftonline.com/<tenant>/v2.0`, and the client id and secret of the identity provider there, with the redirect URI `<ISSUER>/callback`. All three or none. The endpoints are found by discovery at startup, before the identity provider listens. While the upstream provider can't be reached, doesn't answer in time or answers with a server error, as when it is starting from zero instances itself, startup waits for it, for at most `UPSTREAM_TIMEOUT_SECONDS`, and fails after that. A misconfigured upstream provider, e.g. one without a discovery document or with another issuer, fails startup at once. Without them, or `UPSTREAMS`, users can't sign in, and the endpoints of [Signing users in](#signing-users-in) are not served. Its users get the `sub` at the provider as it is. |
| `UPSTREAM_SCOPE` | The scope requested from the upstream provider, with `openid`. Default `openid email profile`. |
| `UPSTREAMS` | Several upstream providers for users to choose from instead, by their ids, separated by commas, e.g. `microsoft,google`, in the order of the buttons of the page users choose on. An id is 1 to 30 lowercase letters and digits, and is permanent, as it is part of the subjects of its users (see [Several upstream providers](#several-upstream-providers)). Not with `UPSTREAM_ISSUER`, `UPSTREAM_CLIENT_ID`, `UPSTREAM_CLIENT_SECRET` and `UPSTREAM_SCOPE`. |
| `UPSTREAM_<ID>_ISSUER`, `UPSTREAM_<ID>_CLIENT_ID`, `UPSTREAM_<ID>_CLIENT_SECRET` | Required for each id of `UPSTREAMS`, in upper case, e.g. `UPSTREAM_GOOGLE_ISSUER` for `google`: as `UPSTREAM_ISSUER`, `UPSTREAM_CLIENT_ID` and `UPSTREAM_CLIENT_SECRET`, with the redirect URI `<ISSUER>/callback/<id>`, e.g. `https://idp.example.com/callback/google`. |
| `UPSTREAM_<ID>_SCOPE` | As `UPSTREAM_SCOPE`. Default `openid email profile`. |
| `UPSTREAM_<ID>_NAME` | The name of the provider shown to users, e.g. `Google`. Default the id. |
| `UPSTREAM_<ID>_KEEP_SUBJECTS` | `true` for the users of the provider to get the `sub` at the provider as it is, rather than `<id>\|<sub>`, as with `UPSTREAM_ISSUER`, except a `sub` starting with the id of another provider and `\|`, whose user isn't signed in. For one provider at most. Default `false`. |
| `CLIENT_ID_METADATA_DOCUMENTS` | Whether clients may be identified by [Client ID Metadata Documents](#client-id-metadata-documents): `none`, `trusted` for the clients of the hosts of `CLIENT_ID_METADATA_HOSTS` only, or `any` for the clients of any host, whose users are asked unless the host is in `CLIENT_ID_METADATA_HOSTS`. Requires an upstream provider. Default `none`. |
| `CLIENT_ID_METADATA_HOSTS` | The trusted hosts of the clients of Client ID Metadata Documents, separated by commas, each a host name in lowercase, e.g. `agent.example.com`, or `*.` and a domain, e.g. `*.example.com`, for its subdomains, trusted on port 443, or followed by `:` and the port it is trusted on instead, e.g. `agent.example.com:8443`. Required with `trusted`, optional with `any`, and not allowed with `none`. |
| `UPSTREAM_TIMEOUT_SECONDS` | How long startup waits for each upstream provider to be discovered. Default 120. |
| `PORT` | Default 8080. |
| `DATABASE` | `mssql` or `pgsql`. Default `mssql`. |
| `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME` | The database. The port defaults to that of the database. |
| `DATABASE_AUTHENTICATION`, `DATABASE_USER`, `DATABASE_PASSWORD`, `DATABASE_ACCESS_TOKEN` | How to log in to the database, as for the [hello world demo](https://the-backend-project.github.io/backend/hello-world/#configuration). Microsoft Entra ID is for `mssql` only. For `ActiveDirectoryServicePrincipal`, which works on the JVM only, build with the Maven profile `entra-id`. |
| `DATABASE_SCHEMA` | Default `identity_provider`. |
| `DATABASE_ROLE` | The role given access to the schema. Required by `migrate`. |
| `MIGRATE_TIMEOUT_SECONDS` | How long `migrate` may take, waiting for the database included. Default 180. |
| `DATABASE_TRUST_SERVER_CERTIFICATE`, `DATABASE_POOL_SIZE`, `DATABASE_QUERY_TIMEOUT_SECONDS` | As for the [hello world demo](https://the-backend-project.github.io/backend/hello-world/#configuration). |

Like the hello world demo, the process serves HTTP by default, and has admin commands to run as one-off processes:

```shell
identity-provider generate-key   # prints a JWK set with a new key, for SIGNING_KEYS
identity-provider migrate        # creates the schema, with credentials allowed to
identity-provider                # serves
```

`migrate` reads only the settings of the database, those starting with `DATABASE`, and `MIGRATE_TIMEOUT_SECONDS`, and
requires `DATABASE_ROLE`. It waits for a database that is not available yet, such as one resuming from auto-pause (see
[The migrate admin process](https://the-backend-project.github.io/backend/schema-creation/#the-migrate-admin-process)).
The others, such as the signing keys, the bootstrap client and the upstream provider, are read and checked only to serve,
so a migration can run in a process that has the app's settings but not its secrets. Serving fails at once on an
incomplete or invalid setting.

To register a client, get a token for the bootstrap client and post the registration:

```shell
token=$(curl -s -u "$BOOTSTRAP_CLIENT_ID:$BOOTSTRAP_CLIENT_SECRET" -d grant_type=client_credentials \
  https://idp.example.com/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"client_id": "orders", "scope": "orders:read orders:write"}' https://idp.example.com/clients
```

The clients to import are a JSON array:

```json
[
  {
    "client_id": "example-wallet",
    "secret_hash": "$2a$10$Uekj8xXissq6Wy3fUSUOW.epdfkVAf3.uY6/DkL8L43gfnvmTrB82",
    "subject": "https://wallet.example.com/provider/example",
    "scope": "payments:read payments:write",
    "client_name": "Example wallet"
  },
  {"client_id": "aggregator", "secret_hash": "$2b$12$..."}
]
```

| Field | Description |
|---|---|
| `client_id` | Required. A client id as for a registration. |
| `secret_hash` | Required. The BCrypt hash of the secret, with the prefix `$2a$`, `$2b$` or `$2y$` and any cost. |
| `subject` | Optional. The `sub` of the client's tokens, as for a registration. |
| `scope` | Optional. The space separated scopes of the client. Absent or empty for none. |
| `grant_types` | Optional. The grant types of the client, as for a registration. Default `["client_credentials"]`. |
| `redirect_uris` | Optional. The redirect URIs of the client, as for a registration. Required for `authorization_code`. |
| `resource` | Optional. The resource of the client, as for a registration. |
| `token_exchange_targets` | Optional. The targets of the client, as for a registration. Required for the token exchange grant. |
| `default_resource` | Optional. The resource the client's tokens are for when it names none, as for a registration. |
| `client_name` | Optional. Only logged. |

Startup fails if the JSON is invalid, a field is unknown or invalid, a client id or a resource is repeated, the resource
of a client not registered yet is another client's, or a client id is that of
the bootstrap client. A client whose client id is taken, e.g. by an earlier start, is kept as is and logged, also if
its resource is now another client's, e.g. as the resources of two clients were swapped in the configuration: changing
an imported client has no effect once it is registered, and a changed `resource` or `default_resource` is logged as a
warning, while other changes, e.g. of the subject or scope, aren't, as a refused registration doesn't give them away: a
changed secret hash locks the client out, as the token endpoint verifies secrets against the hash in the configuration. Likewise, a client id taken by
a client registered through `POST /clients` must not be imported, as the token endpoint would no longer accept its
secret.

A process which resolves the configuration itself, e.g. the signing keys from a key vault, can run the identity
provider on the JVM with `IdentityProvider.run(args, env)`, which takes the commands of the executable and is
configured by the map `env` instead of the environment variables. `IdentityProvider.main(args)` runs it with the
environment variables. Like `main`, `run` exits the process if serving fails to start.

`IdentityProviderTest` runs the identity provider against the test database, with users signing in to a web app with
the OpenID Connect client of the [Nimbus OAuth 2.0 SDK](https://connect2id.com/products/nimbus-oauth-openid-connect-sdk)
and a stub upstream provider.

## Gaps

- Clients can't be changed or removed, and their secrets and keys can't be rotated, other than by registering the next
  keys ahead. This includes imported clients, whose changes
  in the configuration are ignored once they are registered.
- The `jti`s of client assertions are kept for good, one id event for each token request with a client assertion,
  although an assertion which has expired couldn't be used again. Nothing removes them yet.
- The time of a refused client assertion may tell which client ids are clients of `private_key_jwt`, as a wrong secret
  of an imported client tells that it is imported. A minimum time for refusals is
  [#498](https://github.com/the-backend-project/backend/issues/498).
- DPoP has no server-provided nonces, so a proof can be made ahead of time, for up to the 60 seconds a proof is
  accepted, by whoever runs code on the client for a moment. Nonces are
  [#526](https://github.com/the-backend-project/backend/issues/526).
- The thumbprints and `jti`s of DPoP proofs are kept for good, as those of client assertions are.
- An invalid DPoP proof is refused before the client is authenticated, so anyone who knows a client id can make
  `Token refused` warnings with `invalid_dpop_proof` reasons for it, as if the client sent invalid proofs. Refusing it
  after the client is authenticated, as a missing proof is, is
  [#528](https://github.com/the-backend-project/backend/issues/528).
- Tokens can't be revoked, which keeps their lifetime short, and nor can refresh tokens, by
  [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009), other than by using one again: revocation is
  [#4](https://github.com/the-backend-project/identity-provider/issues/4). A code redeemed twice does not revoke the
  tokens issued for it, nor its refresh tokens, as
  [RFC 6749 section 4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) suggests.
- A refresh doesn't ask the upstream provider again, so a user disabled there keeps getting tokens until
  `REFRESH_TOKEN_LIFETIME_SECONDS` since the sign-in has passed, and the claims of the user are those of the sign-in.
  Refreshing at the upstream provider too is
  [#31](https://github.com/the-backend-project/identity-provider/issues/31).
- The hashes of the refresh tokens are kept for good, one id event for each refresh token issued, as those of client
  assertions are, so that one used again is still found.
- Signing users in has no session (so `prompt=none` always fails with `login_required`), and no logout.
- [Public clients](#public-clients) are registered with `POST /clients`, by a client with the scope
  `client-registration`, or identified by [Client ID Metadata Documents](#client-id-metadata-documents): open dynamic
  client registration (RFC 7591) is not supported
  ([#10](https://github.com/the-backend-project/identity-provider/issues/10)). Their redirect
  URIs are `https` or loopback URIs: private-use URI schemes, e.g. `com.example.app:/callback`, which mobile apps use
  (RFC 8252 section 7.1), are not supported. Nor are single-page apps, as the endpoints send no CORS headers, so a
  browser keeps a page of another origin from reading the token response.
- The host of a Client ID Metadata Document is resolved and checked to be public before it is fetched, and resolved
  again by the connection, so a host whose name server answers with a public address first and a private one next (DNS
  rebinding) could have the identity provider fetch from a private address. Pinning the address checked is not done
  yet. The response isn't shown to anyone, only validated as a document, which limits what such a fetch reveals.
- Fetching Client ID Metadata Documents has no rate limit. With `CLIENT_ID_METADATA_DOCUMENTS=any`, anyone can make
  the identity provider fetch any number of URLs, one for each `GET /authorize` with another client id, and of any
  host, so that it may be used to send requests to a third party. Each stores a `Metadata document fetch` and its
  outbox request, and each URL with a valid document a `Client` and the id event of its client id, which are never
  removed, so the event log can be made to grow without bound. A document refused or unavailable isn't cached, and is
  fetched again at the next request. Client ids of a domain whose name server never answers can fill the shared pool
  of the lookups, so that while it is full the documents of every host are refused, those of the hosts trusted by
  `*.` and a domain included, except those of the trusted hosts listed by name, which have a pool of their own. A
  trusted client which shouldn't depend on that is best listed by its host, rather than by `*.` and its domain.
  Limiting the fetches, per host and overall, and caching failures for a while, are
  not done yet. With `trusted`, only the documents of the hosts trusted are fetched.
- The keys of a client of a Client ID Metadata Document are those in its document, `jwks`: `jwks_uri` is not
  supported. The token endpoint uses the document as it was last fetched, and doesn't fetch it again when it has
  expired, so a client whose document no longer exists can redeem its codes and refresh its tokens until the refresh
  tokens of its sign-in expire.
- The consent page of a client of a Client ID Metadata Document is shown at every sign-in, as the consent isn't
  remembered, and the identity provider keeps no session.
- The claims of a user are only those the upstream provider gave when the user signed in. The `sub` is made from the
  upstream provider's, so the users get new subjects if the upstream provider is changed, or its id.
- Accounts can't be linked: a person who signs in with two upstream providers is two users, with two subjects, even
  with the same verified email address.
- A token is for one resource at most: a request with several `resource` parameters, which RFC 8707 allows, is refused
  as a repeated parameter with `invalid_request`, and a token exchange names one target, by `resource` or `audience`.
- Token exchange exchanges access tokens of the identity provider only, for access tokens, on behalf of their subject
  (delegation, with `act`). Actor tokens, impersonation without `act`, `may_act`, and other token types, e.g. ID tokens,
  refresh tokens or the tokens of other issuers, are not supported. Only the client in the `aud` of a token may
  exchange it, and only for the targets registered with it, which can't be changed, as clients can't.
- The image is only run on SQL Server. On PostgreSQL the identity provider is only tested on the JVM.
