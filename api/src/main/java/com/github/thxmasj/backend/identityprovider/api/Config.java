package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.core.database.DatabaseClient;
import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Scopes;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.ImportedClients.ImportedClient;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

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
/// @param lifetimes       how long access tokens and ID tokens are valid, and how long refresh tokens may be used
/// @param bootstrapClient a client registered at startup, which can register other clients
/// @param clients         the clients imported at startup, with the BCrypt hashes of their secrets
/// @param upstreams       the OpenID Connect providers users sign in with, none if users can't sign in
/// @param upstreamTimeout how long serving waits at startup for each upstream provider to be discovered, as it may be
///                        starting itself, e.g. from zero instances
/// @param metadataDocuments which clients identified by Client ID Metadata Documents are accepted
public record Config(
    int port,
    String database,
    DatabaseClient.Config databaseConfig,
    String schema,
    URI issuer,
    String signingKeys,
    Tokens.Lifetimes lifetimes,
    BootstrapClient bootstrapClient,
    List<ImportedClient> clients,
    List<Upstream> upstreams,
    Duration upstreamTimeout,
    MetadataDocumentPolicy metadataDocuments
) {

  /// The schema, unless `DATABASE_SCHEMA` gives another
  public static final String DefaultSchema = "identity_provider";

  public record BootstrapClient(String id, String secret) {}

  /// How long the refresh tokens of a sign-in may be used, unless `REFRESH_TOKEN_LIFETIME_SECONDS` gives another
  static final Duration DefaultRefreshTokenLifetime = Duration.ofDays(1);

  /// How long serving waits for each upstream provider, unless `UPSTREAM_TIMEOUT_SECONDS` gives another
  static final Duration DefaultUpstreamTimeout = Duration.ofSeconds(120);

  /// An upstream OpenID Connect provider users sign in with: the only one, of `UPSTREAM_ISSUER` and the other
  /// variables starting with `UPSTREAM_`, or one of those `UPSTREAMS` lists, of `UPSTREAM_<ID>_ISSUER` and the other
  /// variables starting with `UPSTREAM_<ID>_`
  ///
  /// @param id            the id of the provider, see [com.github.thxmasj.backend.identityprovider.Upstream#id()], or
  ///                      null for the only one
  /// @param name          the name of the provider shown to users, or null for the only one, which isn't shown
  /// @param issuer        the issuer of the upstream provider, at which its discovery document is found
  /// @param clientId      the client id of the identity provider at the upstream provider
  /// @param scope         the scope requested from the upstream provider
  /// @param keepsSubjects whether the users of the provider get its `sub` as it is, see
  ///                      [com.github.thxmasj.backend.identityprovider.Upstream]
  public record Upstream(String id, String name, URI issuer, String clientId, String clientSecret, String scope, boolean keepsSubjects) {

    /// The client of the upstream provider, whose redirect URI is the callback of the provider at the identity provider
    OpenIdConnectClient.Config client(URI identityProviderIssuer) {
      return new OpenIdConnectClient.Config(issuer, clientId, clientSecret, scope, URI.create(identityProviderIssuer + Endpoints.callbackPath(id)));
    }

    /// The name of the environment variable of the provider of the suffix, e.g. `UPSTREAM_GOOGLE_ISSUER`
    String variable(String suffix) {
      return Config.variable(id, suffix);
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
    // Refused rather than ignored, so that the tokens of a deployment which had it don't lose their audience unseen
    if (env.containsKey("TOKEN_AUDIENCE"))
      throw new IllegalArgumentException("Environment variable TOKEN_AUDIENCE is no longer supported: give the clients a default_resource instead");
    var config = new Config(
        Integer.parseInt(env.getOrDefault("PORT", "8080")),
        database,
        DatabaseClient.Config.fromEnvironment(env, database),
        env.getOrDefault("DATABASE_SCHEMA", DefaultSchema),
        issuer(env.get("ISSUER")),
        signingKeys,
        lifetimes(env),
        bootstrapClient(env),
        importedClients(env),
        upstreams(env),
        upstreamTimeout(env),
        metadataDocuments(env)
    );
    if (config.metadataDocuments().enabled() && config.upstreams().isEmpty())
      throw new IllegalArgumentException("Environment variable CLIENT_ID_METADATA_DOCUMENTS requires an upstream provider, as the clients of documents only sign users in");
    return config;
  }

  /// Which clients identified by Client ID Metadata Documents are accepted: by `CLIENT_ID_METADATA_DOCUMENTS`, `none`,
  /// the default, `trusted` or `any`, and the trusted hosts of `CLIENT_ID_METADATA_HOSTS`, separated by commas, whose
  /// clients sign users in without asking them
  static MetadataDocumentPolicy metadataDocuments(Map<String, String> env) {
    String value = env.getOrDefault("CLIENT_ID_METADATA_DOCUMENTS", "none");
    MetadataDocumentPolicy.Mode mode = switch (value) {
      case "none" -> MetadataDocumentPolicy.Mode.None;
      case "trusted" -> MetadataDocumentPolicy.Mode.Trusted;
      case "any" -> MetadataDocumentPolicy.Mode.Any;
      default -> throw new IllegalArgumentException("Environment variable CLIENT_ID_METADATA_DOCUMENTS must be none, trusted or any");
    };
    String hostsValue = env.get("CLIENT_ID_METADATA_HOSTS");
    List<String> hosts = hostsValue == null || hostsValue.isBlank() ? List.of() : Stream.of(hostsValue.split(",", -1)).map(String::strip).toList();
    if (hosts.stream().anyMatch(host -> !MetadataDocumentPolicy.isValidHost(host)))
      throw new IllegalArgumentException("Environment variable CLIENT_ID_METADATA_HOSTS must be a comma separated list of host names in lowercase, e.g. agent.example.com, or *. and a domain, e.g. *.example.com, each optionally with a port, e.g. agent.example.com:8443");
    if (mode == MetadataDocumentPolicy.Mode.None && !hosts.isEmpty())
      throw new IllegalArgumentException("Environment variable CLIENT_ID_METADATA_HOSTS has no effect unless CLIENT_ID_METADATA_DOCUMENTS is trusted or any");
    if (mode == MetadataDocumentPolicy.Mode.Trusted && hosts.isEmpty())
      throw new IllegalArgumentException("Environment variable CLIENT_ID_METADATA_HOSTS is required with CLIENT_ID_METADATA_DOCUMENTS trusted");
    return new MetadataDocumentPolicy(mode, hosts);
  }

  /// The upstream providers: those `UPSTREAMS` lists, the only one of `UPSTREAM_ISSUER`, or none
  private static List<Upstream> upstreams(Map<String, String> env) {
    String ids = env.get("UPSTREAMS");
    boolean only = Stream.of("ISSUER", "CLIENT_ID", "CLIENT_SECRET", "SCOPE").anyMatch(suffix -> env.containsKey(variable(null, suffix)));
    if (ids == null) {
      Upstream upstream = upstream(env, null);
      return upstream != null ? List.of(upstream) : List.of();
    }
    if (only)
      throw new IllegalArgumentException("Environment variable UPSTREAMS can't be given with UPSTREAM_ISSUER, UPSTREAM_CLIENT_ID, UPSTREAM_CLIENT_SECRET or UPSTREAM_SCOPE: give each provider's as UPSTREAM_<ID>_ISSUER and so on");
    var upstreams = new ArrayList<Upstream>();
    for (String id : ids.split(",", -1)) {
      id = id.strip();
      if (!com.github.thxmasj.backend.identityprovider.Upstream.isValidId(id))
        throw new IllegalArgumentException("Environment variable UPSTREAMS must be a comma separated list of ids of 1 to 30 lowercase letters and digits");
      String duplicate = id;
      if (upstreams.stream().anyMatch(u -> u.id().equals(duplicate)))
        throw new IllegalArgumentException("Environment variable UPSTREAMS has " + id + " more than once");
      Upstream upstream = upstream(env, id);
      if (upstream == null)
        throw new IllegalArgumentException("Environment variables " + variable(id, "ISSUER") + ", " + variable(id, "CLIENT_ID") + " and " + variable(id, "CLIENT_SECRET") + " are required for " + id + " of UPSTREAMS");
      upstreams.add(upstream);
    }
    if (upstreams.stream().filter(Upstream::keepsSubjects).count() > 1)
      throw new IllegalArgumentException("At most one upstream provider may have UPSTREAM_<ID>_KEEP_SUBJECTS true, as its subjects are not unique across the providers");
    return List.copyOf(upstreams);
  }

  /// The upstream provider of the id, or of `UPSTREAM_ISSUER` for null, or null if none of its variables are given
  private static Upstream upstream(Map<String, String> env, String id) {
    String issuerVariable = variable(id, "ISSUER");
    String issuer = env.get(issuerVariable);
    String clientId = env.get(variable(id, "CLIENT_ID"));
    String secret = env.get(variable(id, "CLIENT_SECRET"));
    if (issuer == null && clientId == null && secret == null)
      return null;
    if (issuer == null || clientId == null || secret == null)
      throw new IllegalArgumentException("Environment variables " + issuerVariable + ", " + variable(id, "CLIENT_ID") + " and " + variable(id, "CLIENT_SECRET") + " must be given together");
    URI uri = URI.create(issuer);
    if (!"https".equals(uri.getScheme()) && !"http".equals(uri.getScheme()) || uri.getHost() == null || uri.getQuery() != null || uri.getFragment() != null)
      throw new IllegalArgumentException("Environment variable " + issuerVariable + " must be an http(s) URL without query and fragment");
    String scope = env.getOrDefault(variable(id, "SCOPE"), "openid email profile");
    if (!Scopes.isValid(scope) || !Scopes.parse(scope).contains("openid"))
      throw new IllegalArgumentException("Environment variable " + variable(id, "SCOPE") + " must be a space separated list of scopes with openid");
    if (id == null)
      return new Upstream(null, null, uri, clientId, secret, scope, true);
    String name = env.getOrDefault(variable(id, "NAME"), id);
    if (name.isBlank() || name.length() > 100 || name.chars().anyMatch(Character::isISOControl))
      throw new IllegalArgumentException("Environment variable " + variable(id, "NAME") + " must be 1 to 100 characters, not blank and without control characters");
    String keepSubjects = env.getOrDefault(variable(id, "KEEP_SUBJECTS"), "false");
    if (!keepSubjects.equals("true") && !keepSubjects.equals("false"))
      throw new IllegalArgumentException("Environment variable " + variable(id, "KEEP_SUBJECTS") + " must be true or false");
    return new Upstream(id, name, uri, clientId, secret, scope, keepSubjects.equals("true"));
  }

  /// The environment variable of an upstream provider: `UPSTREAM_<SUFFIX>` for the only one, and
  /// `UPSTREAM_<ID>_<SUFFIX>` for one of `UPSTREAMS`
  private static String variable(String id, String suffix) {
    return "UPSTREAM_" + (id != null ? id.toUpperCase(Locale.ROOT) + "_" : "") + suffix;
  }

  /// The lifetimes of the tokens: of access tokens and ID tokens by `TOKEN_LIFETIME_SECONDS`, of the refresh tokens of a
  /// sign-in by `REFRESH_TOKEN_LIFETIME_SECONDS`, and of a refresh token unused by `REFRESH_TOKEN_IDLE_SECONDS`, if it is
  /// given
  private static Tokens.Lifetimes lifetimes(Map<String, String> env) {
    Duration refreshToken = env.containsKey("REFRESH_TOKEN_LIFETIME_SECONDS") ? seconds(env, "REFRESH_TOKEN_LIFETIME_SECONDS") : DefaultRefreshTokenLifetime;
    Duration idle = env.containsKey("REFRESH_TOKEN_IDLE_SECONDS") ? seconds(env, "REFRESH_TOKEN_IDLE_SECONDS") : null;
    if (idle != null && idle.compareTo(refreshToken) > 0)
      throw new IllegalArgumentException("Environment variable REFRESH_TOKEN_IDLE_SECONDS must not be more than REFRESH_TOKEN_LIFETIME_SECONDS");
    return new Tokens.Lifetimes(Duration.ofSeconds(Long.parseLong(env.getOrDefault("TOKEN_LIFETIME_SECONDS", "300"))), refreshToken, idle);
  }

  /// A positive number of seconds of the environment variable
  private static Duration seconds(Map<String, String> env, String variable) {
    Duration duration;
    try {
      duration = Duration.ofSeconds(Long.parseLong(env.get(variable)));
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("Environment variable " + variable + " must be a number of seconds");
    }
    if (!duration.isPositive())
      throw new IllegalArgumentException("Environment variable " + variable + " must be positive");
    return duration;
  }

  private static Duration upstreamTimeout(Map<String, String> env) {
    String timeoutSeconds = env.get("UPSTREAM_TIMEOUT_SECONDS");
    if (timeoutSeconds == null)
      return DefaultUpstreamTimeout;
    Duration timeout;
    try {
      timeout = Duration.ofSeconds(Long.parseLong(timeoutSeconds));
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("Environment variable UPSTREAM_TIMEOUT_SECONDS must be a number of seconds");
    }
    if (!timeout.isPositive())
      throw new IllegalArgumentException("Environment variable UPSTREAM_TIMEOUT_SECONDS must be positive");
    return timeout;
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
