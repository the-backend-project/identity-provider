package com.github.thxmasj.backend.identityprovider.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.thxmasj.backend.core.Migration;
import com.github.thxmasj.backend.core.database.DatabaseClient.Config.Authentication;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.api.ImportedClients.ImportedClient;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

public class ConfigTest {

  private static Map<String, String> env(String... keysAndValues) {
    var env = new HashMap<>(Map.of(
        "DATABASE_HOST", "example.database.windows.net", "DATABASE_NAME", "idp",
        "ISSUER", "https://idp.example.com", "SIGNING_KEYS", "{\"keys\": []}"
    ));
    for (int i = 0; i < keysAndValues.length; i += 2)
      env.put(keysAndValues[i], keysAndValues[i + 1]);
    return env;
  }

  private static final String[] upstream = {
      "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
      "UPSTREAM_ISSUER", "https://login.example.com/tenant/v2.0", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s"
  };

  private static Map<String, String> withUpstream(String... keysAndValues) {
    var env = env(upstream);
    for (int i = 0; i < keysAndValues.length; i += 2)
      env.put(keysAndValues[i], keysAndValues[i + 1]);
    return env;
  }

  @Test
  public void whenClientIdMetadataDocumentsAreNotConfiguredThenNoneAreAccepted() {
    assertThat(Config.forServing(withUpstream()).metadataDocuments()).isEqualTo(MetadataDocumentPolicy.Disabled);
  }

  @Test
  public void whenClientIdMetadataDocumentsAreConfiguredThenTheModeAndTrustedHostsAreRead() {
    var policy = Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "any", "CLIENT_ID_METADATA_HOSTS", "agent.example.com, *.example.org, dev.example.com:8443")).metadataDocuments();
    assertThat(policy.mode()).isEqualTo(MetadataDocumentPolicy.Mode.Any);
    assertThat(policy.trustedHosts()).containsExactly("agent.example.com", "*.example.org", "dev.example.com:8443");
    assertThat(Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "any")).metadataDocuments().trustedHosts()).isEmpty();
    assertThat(Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "trusted", "CLIENT_ID_METADATA_HOSTS", "agent.example.com")).metadataDocuments().mode()).isEqualTo(MetadataDocumentPolicy.Mode.Trusted);
  }

  @Test
  public void whenClientIdMetadataDocumentsAreMisconfiguredThenServingFails() {
    assertThatThrownBy(() -> Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "all")))
        .hasMessageContaining("CLIENT_ID_METADATA_DOCUMENTS must be none, trusted or any");
    assertThatThrownBy(() -> Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "trusted")))
        .hasMessageContaining("CLIENT_ID_METADATA_HOSTS is required");
    assertThatThrownBy(() -> Config.forServing(withUpstream("CLIENT_ID_METADATA_HOSTS", "agent.example.com")))
        .hasMessageContaining("no effect");
    for (String hosts : List.of("Agent.example.com", "https://agent.example.com", "*.", "agent.example.com/x", "*example.com", "a..b"))
      assertThatThrownBy(() -> Config.forServing(withUpstream("CLIENT_ID_METADATA_DOCUMENTS", "any", "CLIENT_ID_METADATA_HOSTS", hosts)))
          .as(hosts)
          .hasMessageContaining("CLIENT_ID_METADATA_HOSTS must be");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENT_ID_METADATA_DOCUMENTS", "any")))
        .hasMessageContaining("requires an upstream provider");
  }

  @Test
  public void whenNoAuthenticationThenSqlPasswordWithUserAndPassword() {
    var config = Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p")).databaseConfig();
    assertThat(config.authentication()).isEqualTo(Authentication.SqlPassword);
    assertThat(config.user()).isEqualTo("u");
    assertThat(config.password()).isEqualTo("p");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u")))
        .hasMessageContaining("DATABASE_PASSWORD");
  }

  @Test
  public void whenServicePrincipalThenClientIdAndSecretAreRequired() {
    var config = Config.forServing(env(
        "DATABASE_AUTHENTICATION", "ActiveDirectoryServicePrincipal", "DATABASE_USER", "client-id", "DATABASE_PASSWORD", "client-secret"
    )).databaseConfig();
    assertThat(config.authentication()).isEqualTo(Authentication.ActiveDirectoryServicePrincipal);
    assertThat(config.user()).isEqualTo("client-id");
    assertThat(config.password()).isEqualTo("client-secret");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryServicePrincipal", "DATABASE_USER", "client-id")))
        .hasMessageContaining("DATABASE_PASSWORD");
  }

  @Test
  public void whenManagedIdentityThenUserIsOptionalAndPasswordIsNotAllowed() {
    var systemAssigned = Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity")).databaseConfig();
    assertThat(systemAssigned.authentication()).isEqualTo(Authentication.ActiveDirectoryManagedIdentity);
    assertThat(systemAssigned.user()).isNull();
    assertThat(systemAssigned.password()).isNull();
    var userAssigned = Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity", "DATABASE_USER", "client-id")).databaseConfig();
    assertThat(userAssigned.user()).isEqualTo("client-id");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity", "DATABASE_PASSWORD", "p")))
        .hasMessageContaining("DATABASE_PASSWORD");
  }

  @Test
  public void whenAccessTokenThenTokenIsRequiredAndUserAndPasswordAreNotAllowed() {
    var config = Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryAccessToken", "DATABASE_ACCESS_TOKEN", "token")).databaseConfig();
    assertThat(config.authentication()).isEqualTo(Authentication.ActiveDirectoryAccessToken);
    assertThat(config.user()).isNull();
    assertThat(config.password()).isEqualTo("token");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryAccessToken")))
        .hasMessageContaining("DATABASE_ACCESS_TOKEN");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryAccessToken", "DATABASE_ACCESS_TOKEN", "token", "DATABASE_USER", "u")))
        .hasMessageContaining("DATABASE_USER");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryAccessToken", "DATABASE_ACCESS_TOKEN", "token", "DATABASE_PASSWORD", "p")))
        .hasMessageContaining("DATABASE_PASSWORD");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "DATABASE_ACCESS_TOKEN", "token")))
        .hasMessageContaining("DATABASE_ACCESS_TOKEN");
  }

  @Test
  public void whenAuthenticationIsUnknownOrEntraIdOnPgsqlThenFails() {
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_AUTHENTICATION", "Kerberos", "DATABASE_USER", "u", "DATABASE_PASSWORD", "p")))
        .hasMessageContaining("DATABASE_AUTHENTICATION");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE", "pgsql", "DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity")))
        .hasMessageContaining("pgsql");
  }

  private static final String hash = "$2a$10$Uekj8xXissq6Wy3fUSUOW.epdfkVAf3.uY6/DkL8L43gfnvmTrB82";

  private static Map<String, String> clients(String json) {
    return env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENTS", json);
  }

  @Test
  public void whenClientsAreGivenInlineOrInFileThenTheyAreImported() throws Exception {
    String json = """
        [
          {"client_id": "a", "secret_hash": "%s", "subject": "https://wallet.example.com/provider/example", "scope": "x y", "client_name": "A"},
          {"client_id": "b", "secret_hash": "%s", "scope": ""},
          {"client_id": "c", "secret_hash": "%s", "subject": null},
          {"client_id": "d", "secret_hash": "%s", "grant_types": ["authorization_code"], "redirect_uris": ["https://app.example.com/callback"], "default_resource": "HTTPS://api.example.com/"},
          {"client_id": "e", "secret_hash": "%s", "resource": "https://mcp.example.com/mcp", "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"], "token_exchange_targets": ["orders", "https://api.example.com"]}
        ]
        """.formatted(hash, hash.replace("$2a$", "$2b$"), hash.replace("$2a$", "$2y$"), hash, hash);
    var inline = Config.forServing(clients(json)).clients();
    var clientCredentials = List.of(Clients.ClientCredentials);
    assertThat(inline).containsExactly(
        new ImportedClient("a", hash, "https://wallet.example.com/provider/example", "x y", "A", clientCredentials, List.of(), null, List.of(), null),
        new ImportedClient("b", hash.replace("$2a$", "$2b$"), null, "", null, clientCredentials, List.of(), null, List.of(), null),
        new ImportedClient("c", hash.replace("$2a$", "$2y$"), null, "", null, clientCredentials, List.of(), null, List.of(), null),
        new ImportedClient("d", hash, null, "", null, List.of(Clients.AuthorizationCode), List.of("https://app.example.com/callback"), null, List.of(), "https://api.example.com"),
        new ImportedClient("e", hash, null, "", null, List.of(Clients.TokenExchange), List.of(), "https://mcp.example.com/mcp", List.of("orders", "https://api.example.com"), null)
    );
    Path file = Files.createTempFile("clients", ".json");
    try {
      Files.writeString(file, json);
      assertThat(Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENTS_FILE", file.toString())).clients())
          .isEqualTo(inline);
    } finally {
      Files.delete(file);
    }
    assertThat(Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p")).clients()).isEmpty();
    // The default resource of d is the resource of no imported client, as they are registered
    assertThat(ImportedClients.unknownDefaultResources(inline)).singleElement().asString()
        .contains("https://api.example.com").contains("imported client d");
    var withApi = new ArrayList<>(inline);
    withApi.add(new ImportedClient("api", hash, null, "", null, clientCredentials, List.of(), "https://api.example.com", List.of(), null));
    assertThat(ImportedClients.unknownDefaultResources(withApi)).isEmpty();
  }

  @Test
  public void whenClientsAreInvalidThenFails() {
    for (String json : List.of(
        "not json",
        "{}",
        "[42]",
        "[{\"secret_hash\": \"%s\"}]".formatted(hash),
        "[{\"client_id\": \"not valid\", \"secret_hash\": \"%s\"}]".formatted(hash),
        "[{\"client_id\": \"a\"}]",
        "[{\"client_id\": \"a\", \"secret_hash\": \"plain-secret\"}]",
        "[{\"client_id\": \"a\", \"secret_hash\": \"{bcrypt}%s\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\"}]".formatted(hash.replace("$2a$", "$2x$")),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"subject\": \" \"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"scope\": \"a  b\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"scope\": [\"a\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"secret\": \"s\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"grant_types\": [\"password\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"grant_types\": \"authorization_code\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"grant_types\": [\"authorization_code\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"grant_types\": [\"authorization_code\"], \"redirect_uris\": [\"http://app.example.com/callback\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"redirect_uris\": [\"https://app.example.com/callback\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"resource\": \"no-uri\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"resource\": \"https://x.example.com\"}, {\"client_id\": \"b\", \"secret_hash\": \"%s\", \"resource\": \"HTTPS://x.example.com/\"}]".formatted(hash, hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"resource\": \"https://mcp.example.com/#fragment\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"default_resource\": \"no-uri\"}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"grant_types\": [\"urn:ietf:params:oauth:grant-type:token-exchange\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\", \"token_exchange_targets\": [\"orders\"]}]".formatted(hash),
        "[{\"client_id\": \"a\", \"secret_hash\": \"%s\"}, {\"client_id\": \"a\", \"secret_hash\": \"%s\"}]".formatted(hash, hash)
    ))
      assertThatThrownBy(() -> Config.forServing(clients(json))).as(json).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void whenTokenAudienceIsSetThenFails() {
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "TOKEN_AUDIENCE", "api")))
        .hasMessageContaining("default_resource");
  }

  @Test
  public void whenClientsAreAmbiguousOrMissingThenFails() {
    String json = "[{\"client_id\": \"admin\", \"secret_hash\": \"%s\"}]".formatted(hash);
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENTS", json, "CLIENTS_FILE", "/clients.json")))
        .hasMessageContaining("CLIENTS_FILE and CLIENTS");
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENTS_FILE", "/does/not/exist.json")))
        .hasMessageContaining("CLIENTS_FILE");
    assertThatThrownBy(() -> Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "CLIENTS", json, "BOOTSTRAP_CLIENT_ID", "admin", "BOOTSTRAP_CLIENT_SECRET", "A_bootstrap_secret_of_32_characters"
    ))).hasMessageContaining("bootstrap");
  }

  @Test
  public void whenUpstreamIsGivenThenItIsConfiguredWithDefaultScopeAndTimeout() {
    var config = Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "UPSTREAM_ISSUER", "https://login.example.com/tenant/v2.0", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s"
    ));
    assertThat(config.upstreams()).hasSize(1);
    var upstream = config.upstreams().getFirst();
    assertThat(upstream.id()).isNull();
    assertThat(upstream.issuer().toString()).isEqualTo("https://login.example.com/tenant/v2.0");
    assertThat(upstream.clientId()).isEqualTo("idp");
    assertThat(upstream.scope()).isEqualTo("openid email profile");
    // The only provider keeps the subjects of its users, and its callback
    assertThat(upstream.keepsSubjects()).isTrue();
    assertThat(upstream.client(URI.create("https://idp.example.com")).redirectUri().toString()).isEqualTo("https://idp.example.com/callback");
    assertThat(config.upstreamTimeout()).isEqualTo(Duration.ofSeconds(120));
    assertThat(Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "UPSTREAM_ISSUER", "https://login.example.com/tenant/v2.0", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s",
        "UPSTREAM_TIMEOUT_SECONDS", "30"
    )).upstreamTimeout()).isEqualTo(Duration.ofSeconds(30));
    assertThat(Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p")).upstreams()).isEmpty();
  }

  @Test
  public void whenSeveralUpstreamsAreGivenThenEachIsConfiguredWithItsOwnVariables() {
    var config = Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "UPSTREAMS", "microsoft, google",
        "UPSTREAM_MICROSOFT_ISSUER", "https://login.microsoftonline.com/tenant/v2.0", "UPSTREAM_MICROSOFT_CLIENT_ID", "idp-ms",
        "UPSTREAM_MICROSOFT_CLIENT_SECRET", "s1", "UPSTREAM_MICROSOFT_NAME", "Microsoft", "UPSTREAM_MICROSOFT_KEEP_SUBJECTS", "true",
        "UPSTREAM_GOOGLE_ISSUER", "https://accounts.google.com", "UPSTREAM_GOOGLE_CLIENT_ID", "idp-google",
        "UPSTREAM_GOOGLE_CLIENT_SECRET", "s2", "UPSTREAM_GOOGLE_SCOPE", "openid email",
        "UPSTREAM_TIMEOUT_SECONDS", "30"
    ));
    assertThat(config.upstreams()).extracting(Config.Upstream::id).containsExactly("microsoft", "google");
    var microsoft = config.upstreams().get(0);
    assertThat(microsoft.name()).isEqualTo("Microsoft");
    assertThat(microsoft.clientId()).isEqualTo("idp-ms");
    assertThat(microsoft.scope()).isEqualTo("openid email profile");
    assertThat(microsoft.keepsSubjects()).isTrue();
    var google = config.upstreams().get(1);
    // The name defaults to the id
    assertThat(google.name()).isEqualTo("google");
    assertThat(google.issuer().toString()).isEqualTo("https://accounts.google.com");
    assertThat(google.clientSecret()).isEqualTo("s2");
    assertThat(google.scope()).isEqualTo("openid email");
    assertThat(google.keepsSubjects()).isFalse();
    assertThat(google.client(URI.create("https://idp.example.com")).redirectUri().toString()).isEqualTo("https://idp.example.com/callback/google");
    assertThat(config.upstreamTimeout()).isEqualTo(Duration.ofSeconds(30));
  }

  @Test
  public void whenSeveralUpstreamsAreIncompleteOrInvalidThenFails() {
    String[] google = {"UPSTREAM_GOOGLE_ISSUER", "https://accounts.google.com", "UPSTREAM_GOOGLE_CLIENT_ID", "idp", "UPSTREAM_GOOGLE_CLIENT_SECRET", "s"};
    String[] apple = {"UPSTREAM_APPLE_ISSUER", "https://appleid.apple.com", "UPSTREAM_APPLE_CLIENT_ID", "idp", "UPSTREAM_APPLE_CLIENT_SECRET", "s"};
    assertThatThrownBy(() -> Config.forServing(env(concat(new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google,apple"}, google))))
        .hasMessageContaining("UPSTREAM_APPLE_ISSUER");
    assertThatThrownBy(() -> Config.forServing(env(concat(new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google", "UPSTREAM_GOOGLE_CLIENT_ID", "idp"}))))
        .hasMessageContaining("UPSTREAM_GOOGLE_ISSUER");
    for (String ids : new String[] {"Google", "google,", "entra-id", "google,google"})
      assertThatThrownBy(() -> Config.forServing(env(concat(new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", ids}, google))))
          .as(ids)
          .hasMessageContaining("UPSTREAMS");
    // The only provider's variables can't be mixed with several
    assertThatThrownBy(() -> Config.forServing(env(concat(
        new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google", "UPSTREAM_ISSUER", "https://login.example.com"}, google
    )))).hasMessageContaining("UPSTREAMS");
    assertThatThrownBy(() -> Config.forServing(env(concat(
        new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google", "UPSTREAM_GOOGLE_SCOPE", "email"}, google
    )))).hasMessageContaining("UPSTREAM_GOOGLE_SCOPE");
    assertThatThrownBy(() -> Config.forServing(env(concat(
        new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google", "UPSTREAM_GOOGLE_KEEP_SUBJECTS", "yes"}, google
    )))).hasMessageContaining("UPSTREAM_GOOGLE_KEEP_SUBJECTS");
    // Subjects kept by two providers could be the same for different users
    assertThatThrownBy(() -> Config.forServing(env(concat(
        new String[] {"DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAMS", "google,apple", "UPSTREAM_GOOGLE_KEEP_SUBJECTS", "true", "UPSTREAM_APPLE_KEEP_SUBJECTS", "true"},
        concat(google, apple)
    )))).hasMessageContaining("KEEP_SUBJECTS");
  }

  private static String[] concat(String[]... arrays) {
    return java.util.Arrays.stream(arrays).flatMap(java.util.Arrays::stream).toArray(String[]::new);
  }

  @Test
  public void whenUpstreamIsIncompleteOrInvalidThenFails() {
    assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "UPSTREAM_ISSUER", "https://login.example.com")))
        .hasMessageContaining("UPSTREAM_CLIENT_ID");
    assertThatThrownBy(() -> Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "UPSTREAM_ISSUER", "login.example.com", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s"
    ))).hasMessageContaining("UPSTREAM_ISSUER");
    assertThatThrownBy(() -> Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "UPSTREAM_ISSUER", "https://login.example.com", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s", "UPSTREAM_SCOPE", "email"
    ))).hasMessageContaining("UPSTREAM_SCOPE");
    for (String timeout : new String[] {"soon", "0"})
      assertThatThrownBy(() -> Config.forServing(env(
          "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
          "UPSTREAM_ISSUER", "https://login.example.com", "UPSTREAM_CLIENT_ID", "idp", "UPSTREAM_CLIENT_SECRET", "s", "UPSTREAM_TIMEOUT_SECONDS", timeout
      ))).hasMessageContaining("UPSTREAM_TIMEOUT_SECONDS");
  }

  @Test
  public void anImportedClientOfTheAuthorizationCodeGrantMayHaveTheRefreshTokenGrant() {
    var imported = Config.forServing(clients("""
        [{"client_id": "r", "secret_hash": "%s", "grant_types": ["authorization_code", "refresh_token"], "redirect_uris": ["https://app.example.com/callback"]}]
        """.formatted(hash))).clients();
    assertThat(imported.getFirst().grantTypes()).containsExactly(Clients.AuthorizationCode, Clients.RefreshToken);
    assertThatThrownBy(() -> Config.forServing(clients("""
        [{"client_id": "r", "secret_hash": "%s", "grant_types": ["client_credentials", "refresh_token"]}]
        """.formatted(hash))))
        .hasMessageContaining("refresh_token grant is only for a client of the authorization_code grant");
  }

  @Test
  public void refreshTokensMayBeUsedForADayWithoutIdleTimeoutUnlessConfigured() {
    var defaults = Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p")).lifetimes();
    assertThat(defaults.accessToken()).isEqualTo(Duration.ofSeconds(300));
    assertThat(defaults.refreshToken()).isEqualTo(Duration.ofDays(1));
    assertThat(defaults.refreshTokenIdle()).isNull();

    var configured = Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p",
        "TOKEN_LIFETIME_SECONDS", "60", "REFRESH_TOKEN_LIFETIME_SECONDS", "28800", "REFRESH_TOKEN_IDLE_SECONDS", "3600"
    )).lifetimes();
    assertThat(configured.accessToken()).isEqualTo(Duration.ofMinutes(1));
    assertThat(configured.refreshToken()).isEqualTo(Duration.ofHours(8));
    assertThat(configured.refreshTokenIdle()).isEqualTo(Duration.ofHours(1));
  }

  @Test
  public void whenRefreshTokenLifetimesAreInvalidThenServingFails() {
    for (String variable : new String[] {"REFRESH_TOKEN_LIFETIME_SECONDS", "REFRESH_TOKEN_IDLE_SECONDS"})
      for (String seconds : new String[] {"a day", "0", "-1"})
        assertThatThrownBy(() -> Config.forServing(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", variable, seconds)))
            .hasMessageContaining(variable);
    // An idle timeout longer than the lifetime would never apply
    assertThatThrownBy(() -> Config.forServing(env(
        "DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "REFRESH_TOKEN_LIFETIME_SECONDS", "3600", "REFRESH_TOKEN_IDLE_SECONDS", "7200"
    ))).hasMessageContaining("REFRESH_TOKEN_IDLE_SECONDS");
  }

  /// A provider keeping the subjects beside others is warned about, as subjects it gave before may start with their ids
  @Test
  public void whenAnUpstreamKeepsTheSubjectsBesideOthersThenItIsWarnedAbout() {
    URI issuer = URI.create("https://login.example.com");
    var auth0 = new Config.Upstream("auth0", "Auth0", issuer, "c", "s", "openid", true);
    var apple = new Config.Upstream("apple", "Apple", issuer, "c", "s", "openid", false);
    var google = new Config.Upstream("google", "Google", issuer, "c", "s", "openid", false);

    assertThat(IdentityProvider.keptSubjectsWarning(List.of(auth0, apple, google))).hasValueSatisfying(warning -> assertThat(warning)
        .contains("auth0").contains("apple|, google|").contains("UPSTREAM_AUTH0_KEEP_SUBJECTS"));
    assertThat(IdentityProvider.keptSubjectsWarning(List.of(apple, google))).isEmpty();
    assertThat(IdentityProvider.keptSubjectsWarning(List.of(new Config.Upstream(null, null, issuer, "c", "s", "openid", true)))).isEmpty();
  }

  @Test
  public void whenServingThenIssuerAndSigningKeysAreRequired() {
    var env = env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p");
    env.remove("ISSUER");
    assertThatThrownBy(() -> Config.forServing(env)).hasMessageContaining("ISSUER");
    env.put("ISSUER", "https://idp.example.com");
    env.remove("SIGNING_KEYS");
    assertThatThrownBy(() -> Config.forServing(env)).hasMessageContaining("SIGNING_KEYS");
    assertThat(Migration.Config.fromEnvironment(env("DATABASE_USER", "u", "DATABASE_PASSWORD", "p", "DATABASE_ROLE", "idp"), Config.DefaultSchema).schema())
        .isEqualTo("identity_provider");
  }

  @Test
  public void whenMigratingThenOnlyTheSettingsOfTheDatabaseAreRead() {
    // As in a process given the settings but not the secrets, which migrating doesn't need
    var env = env(
        "DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity", "DATABASE_ROLE", "idp",
        "UPSTREAM_ISSUER", "https://login.example.com", "UPSTREAM_CLIENT_ID", "idp",
        "BOOTSTRAP_CLIENT_ID", "admin",
        "CLIENTS_FILE", "/does/not/exist.json"
    );
    env.remove("ISSUER");
    env.remove("SIGNING_KEYS");
    var config = Migration.Config.fromEnvironment(env, Config.DefaultSchema);
    assertThat(config.role()).isEqualTo("idp");
    assertThat(config.schema()).isEqualTo("identity_provider");
    env.put("ISSUER", "https://idp.example.com");
    env.put("SIGNING_KEYS", "{\"keys\": []}");
    assertThatThrownBy(() -> Config.forServing(env)).hasMessageContaining("BOOTSTRAP_CLIENT_SECRET");
    env.remove("BOOTSTRAP_CLIENT_ID");
    assertThatThrownBy(() -> Config.forServing(env)).hasMessageContaining("CLIENTS_FILE");
    env.remove("CLIENTS_FILE");
    assertThatThrownBy(() -> Config.forServing(env)).hasMessageContaining("UPSTREAM_CLIENT_SECRET");
  }

  @Test
  public void whenEntraIdThenMssqlDataSourceUsesIt() {
    var config = Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryManagedIdentity", "DATABASE_USER", "client-id")).databaseConfig();
    var dataSource = (com.microsoft.sqlserver.jdbc.SQLServerDataSource) new com.github.thxmasj.backend.database.mssql.MssqlDatabase().dataSource(config);
    // The tokens are fetched by the application rather than by the driver, which would need azure-identity for that
    assertThat(dataSource.getAuthentication()).isEqualTo("NotSpecified");
    assertThat(dataSource.getUser()).isNull();
    assertThat(dataSource.getAccessTokenCallback()).isNotNull();

    config = Config.forServing(env("DATABASE_AUTHENTICATION", "ActiveDirectoryAccessToken", "DATABASE_ACCESS_TOKEN", "token")).databaseConfig();
    dataSource = (com.microsoft.sqlserver.jdbc.SQLServerDataSource) new com.github.thxmasj.backend.database.mssql.MssqlDatabase().dataSource(config);
    assertThat(dataSource.getAccessToken()).isEqualTo("token");
    assertThat(dataSource.getUser()).isNull();
  }

}
