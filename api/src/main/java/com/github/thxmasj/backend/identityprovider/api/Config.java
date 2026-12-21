package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.core.database.DatabaseClient;
import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Scopes;
import com.github.thxmasj.backend.identityprovider.api.ImportedClients.ImportedClient;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/// All configuration is read from environment variables (12-factor III). Only settings with a sensible value in every
/// deploy have defaults; credentials, keys and the location of the database never do.
///
/// Serving reads all the settings, with [#forServing(Map)]. The migrate admin process reads only those of the database,
/// with [com.github.thxmasj.backend.core.Migration], so that a migration needs neither the secrets nor the
/// other settings only serving uses.
///
/// @param database        the name of the database, `mssql` or `pgsql`
/// @param issuer          the URL the identity provider is reached at, which is the `iss` of its tokens
/// @param signingKeys     a JWK set with the private keys. The first key signs the tokens, and the public keys of all
///                        are published, so a new key can be published before it is used.
/// @param tokenLifetime   how long an access token is valid
/// @param audience        the `aud` of the access tokens, if any
/// @param bootstrapClient a client registered at startup, which can register other clients
/// @param clients         the clients imported at startup, with the BCrypt hashes of their secrets
/// @param upstream        the OpenID Connect provider users sign in with, or null if users can't sign in
public record Config(
    int port,
    String database,
    DatabaseClient.Config databaseConfig,
    String schema,
    URI issuer,
    String signingKeys,
    Duration tokenLifetime,
    String audience,
    BootstrapClient bootstrapClient,
    List<ImportedClient> clients,
    Upstream upstream
) {

  /// The schema, unless `DATABASE_SCHEMA` gives another
  public static final String DefaultSchema = "identity_provider";

  public record BootstrapClient(String id, String secret) {}

  /// The upstream OpenID Connect provider users sign in with
  ///
  /// @param issuer   the issuer of the upstream provider, at which its discovery document is found
  /// @param clientId the client id of the identity provider at the upstream provider
  /// @param scope    the scope requested from the upstream provider
  /// @param timeout  how long serving waits at startup for the upstream provider to be discovered, as it may be
  ///                 starting itself, e.g. from zero instances
  public record Upstream(URI issuer, String clientId, String clientSecret, String scope, Duration timeout) {

    /// How long serving waits for the upstream provider, unless `UPSTREAM_TIMEOUT_SECONDS` gives another
    static final Duration DefaultTimeout = Duration.ofSeconds(120);

    /// The client of the upstream provider, whose redirect URI is the `/callback` of the identity provider
    OpenIdConnectClient.Config client(URI identityProviderIssuer) {
      return new OpenIdConnectClient.Config(issuer, clientId, clientSecret, scope, URI.create(identityProviderIssuer + "/callback"));
    }

  }

  /// The configuration serving needs, with all the settings checked, so that an incomplete or invalid one fails at
  /// once
  public static Config forServing(Map<String, String> env) {
    String database = env.getOrDefault("DATABASE", "mssql");
    if (!env.containsKey("ISSUER"))
      throw new IllegalArgumentException("Environment variable ISSUER is required");
    String signingKeys = env.get("SIGNING_KEYS");
    if (signingKeys == null || signingKeys.isBlank())
      throw new IllegalArgumentException("Environment variable SIGNING_KEYS is required");
    return new Config(
        Integer.parseInt(env.getOrDefault("PORT", "8080")),
        database,
        DatabaseClient.Config.fromEnvironment(env, database),
        env.getOrDefault("DATABASE_SCHEMA", DefaultSchema),
        issuer(env.get("ISSUER")),
        signingKeys,
        Duration.ofSeconds(Long.parseLong(env.getOrDefault("TOKEN_LIFETIME_SECONDS", "300"))),
        env.get("TOKEN_AUDIENCE"),
        bootstrapClient(env),
        importedClients(env),
        upstream(env)
    );
  }

  private static Upstream upstream(Map<String, String> env) {
    String issuer = env.get("UPSTREAM_ISSUER");
    String clientId = env.get("UPSTREAM_CLIENT_ID");
    String secret = env.get("UPSTREAM_CLIENT_SECRET");
    if (issuer == null && clientId == null && secret == null)
      return null;
    if (issuer == null || clientId == null || secret == null)
      throw new IllegalArgumentException("Environment variables UPSTREAM_ISSUER, UPSTREAM_CLIENT_ID and UPSTREAM_CLIENT_SECRET must be given together");
    URI uri = URI.create(issuer);
    if (!"https".equals(uri.getScheme()) && !"http".equals(uri.getScheme()) || uri.getHost() == null || uri.getQuery() != null || uri.getFragment() != null)
      throw new IllegalArgumentException("Environment variable UPSTREAM_ISSUER must be an http(s) URL without query and fragment");
    String scope = env.getOrDefault("UPSTREAM_SCOPE", "openid email profile");
    if (!Scopes.isValid(scope) || !Scopes.parse(scope).contains("openid"))
      throw new IllegalArgumentException("Environment variable UPSTREAM_SCOPE must be a space separated list of scopes with openid");
    Duration timeout = Upstream.DefaultTimeout;
    String timeoutSeconds = env.get("UPSTREAM_TIMEOUT_SECONDS");
    if (timeoutSeconds != null) {
      try {
        timeout = Duration.ofSeconds(Long.parseLong(timeoutSeconds));
      } catch (NumberFormatException e) {
        throw new IllegalArgumentException("Environment variable UPSTREAM_TIMEOUT_SECONDS must be a number of seconds");
      }
      if (!timeout.isPositive())
        throw new IllegalArgumentException("Environment variable UPSTREAM_TIMEOUT_SECONDS must be positive");
    }
    return new Upstream(uri, clientId, secret, scope, timeout);
  }

  private static List<ImportedClient> importedClients(Map<String, String> env) {
    List<ImportedClient> clients = ImportedClients.fromEnvironment(env);
    String bootstrapId = env.get("BOOTSTRAP_CLIENT_ID");
    if (clients.stream().anyMatch(client -> client.clientId().equals(bootstrapId)))
      throw new IllegalArgumentException("The bootstrap client " + bootstrapId + " can't also be imported");
    return clients;
  }

  private static URI issuer(String value) {
    URI issuer = URI.create(value);
    // RFC 8414 section 2
    if (!"https".equals(issuer.getScheme()) && !"http".equals(issuer.getScheme()) || issuer.getHost() == null
        || issuer.getQuery() != null || issuer.getFragment() != null)
      throw new IllegalArgumentException("Environment variable ISSUER must be an http(s) URL without query and fragment");
    return value.endsWith("/") ? URI.create(value.substring(0, value.length() - 1)) : issuer;
  }

  private static BootstrapClient bootstrapClient(Map<String, String> env) {
    String id = env.get("BOOTSTRAP_CLIENT_ID");
    String secret = env.get("BOOTSTRAP_CLIENT_SECRET");
    if (id == null && secret == null)
      return null;
    if (id == null || secret == null)
      throw new IllegalArgumentException("Environment variables BOOTSTRAP_CLIENT_ID and BOOTSTRAP_CLIENT_SECRET must be given together");
    if (!Clients.isValidClientId(id))
      throw new IllegalArgumentException("Environment variable BOOTSTRAP_CLIENT_ID is not a valid client id");
    if (secret.length() < 32)
      throw new IllegalArgumentException("Environment variable BOOTSTRAP_CLIENT_SECRET must have at least 32 characters");
    return new BootstrapClient(id, secret);
  }

}
