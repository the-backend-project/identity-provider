# Identity provider

An OAuth 2.0 authorization server for the
[client credentials grant](https://www.rfc-editor.org/rfc/rfc6749#section-4.4) and the
[authorization code grant](https://www.rfc-editor.org/rfc/rfc6749#section-4.1), with
[resource indicators](https://www.rfc-editor.org/rfc/rfc8707) and
[token exchange](https://www.rfc-editor.org/rfc/rfc8693) for a service calling another on behalf of the user, and an
[OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) provider for web apps to sign users in with,
and public clients that can't keep a secret, such as native apps and MCP clients, with PKCE, registered or identified
by [Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/), and
with [refresh tokens](https://www.rfc-editor.org/rfc/rfc6749#section-6), rotated at each use, to keep the users
signed in.
Users sign in with an upstream OpenID Connect provider, e.g. Microsoft Entra ID, or choose one of several, e.g.
Microsoft or Google, so they keep their single sign-on and no passwords are kept here. Clients get access tokens to
call other services with, and the services verify the tokens with the identity provider's public keys, e.g. with the
[`bearerToken` authorizer](https://the-backend-project.github.io/backend/http/#access-tokens) of the HTTP inbox.

It is built on the libraries of [the backend project](https://the-backend-project.github.io/backend/): the state
machine, the [HTTP inbox](https://the-backend-project.github.io/backend/inbox/), which receives its requests, and the
[HTTP outbox](https://the-backend-project.github.io/backend/outbox/), with which it redeems codes at the upstream
provider. An identity provider is security-critical: every service that trusts its tokens is only as safe as it is.
This one is fully audited, with every registration, token and refusal of a client that identified itself in the event
log, and its flows can be read as the diagrams drawn from its transitions.

See [docs/identity-provider.md](docs/identity-provider.md) for its model, endpoints, credentials, how it signs users
in, its backoffice, and how to run and configure it.

## Modules

The identity provider has the
[modules of an app](https://the-backend-project.github.io/backend/apps/#modules-of-an-app) of the backend project. Each
process is a native image of its own.

```
domain/      identity-provider-domain: the clients, token requests, authorizations and sign-ins with the upstream
             provider, a library without a main class
api/         identity-provider-api: native image of the identity provider, its endpoints, signing keys, imported
             clients, configuration and the migration
backoffice/  identity-provider-backoffice: native image of the backoffice, in which users look up the clients,
             authorizations and token requests
diagrams/    identity-provider-diagrams: draws the diagrams of the docs into docs/images, run by bin/draw-diagrams.sh
database/    the SQL that compose.yaml provisions the database with
```

## Building

Requires Java 25 and Maven 3.9 or later. The [backend libraries](https://the-backend-project.github.io/backend/) are
published to GitHub Packages, which takes a token also for a public package: a personal access token (classic) with
the scope `read:packages`, in `~/.m2/settings.xml` for the repository `github`:

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>your GitHub username</username>
      <password>the token</password>
    </server>
  </servers>
</settings>
```

Then:

```shell
mvn verify
```

The tests run against SQL Server on port 11433, which `bin/start-mssql.sh` starts, or against PostgreSQL on port 15432,
which `bin/start-postgres.sh` starts, with `-Ddatabase=pgsql-jdbc`, `-Ddatabase=pgsql-r2dbc` or
`-Ddatabase=pgsql-vertx`. The tests log in as roles that can only create schemas and use them, which the scripts
create with the files in `test`.

Every artifact Maven resolves is verified against the SHA-256 checksums in `.mvn/checksums/checksums.sha256`. After
adding or upgrading a dependency or plugin, record them as
[the backend project does](https://github.com/the-backend-project/backend/blob/main/CONTRIBUTING.md#dependency-checksums),
and sort the file with `LC_ALL=C sort`.

The images are built with Docker from the jars Maven builds, which `compose.yaml` does too (see
[Running](docs/identity-provider.md#running)):

```shell
mvn package -DskipTests
docker build -f api/Dockerfile -t identity-provider-api .
docker build -f backoffice/Dockerfile -t identity-provider-backoffice .
```

After changing the entity types, draw the diagrams of the docs again, which needs Graphviz (`dot`), and commit them:

```shell
bin/draw-diagrams.sh
```

## Releasing

A release created on GitHub, with a tag such as `0.7.0`, runs the workflow [Release](.github/workflows/release.yml),
which publishes the images of the identity provider and its backoffice, built from the release's version, with the
reusable workflow `publish.yml` of [the-backend-project/agents](https://github.com/the-backend-project/agents#publishing-a-release):

- `ghcr.io/the-backend-project/identity-provider-api:<version>`
- `ghcr.io/the-backend-project/identity-provider-backoffice:<version>`

A deployment pins an image by the digest the workflow reports. To deploy the identity provider to Azure, see
[deploy-azure](https://github.com/the-backend-project/deploy-azure#deploying-the-identity-provider).

The version of the backend libraries is `backend.version` in [pom.xml](pom.xml), with the parent pom's version, which
a release of the backend project asks to raise in an issue here.
