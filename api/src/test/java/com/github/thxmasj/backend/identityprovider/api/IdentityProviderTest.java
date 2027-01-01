package com.github.thxmasj.backend.identityprovider.api;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.Severity;
import com.github.thxmasj.backend.core.StateMachine;
import com.github.thxmasj.backend.core.test.Init;
import com.github.thxmasj.backend.http.inbox.Form;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.HttpServer;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.http.outbox.AccessTokenSupplier;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.http.outbox.NettyHttpClient;
import com.github.thxmasj.backend.http.outbox.NettyHttpClientBuilder;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.Config.BootstrapClient;
import com.github.thxmasj.backend.identityprovider.api.ImportedClients.ImportedClient;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.auth.JWTAuthenticationClaimsSet;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.AuthorizationResponse;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.oauth2.sdk.TokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser;
import com.nimbusds.openid.connect.sdk.UserInfoRequest;
import com.nimbusds.openid.connect.sdk.UserInfoResponse;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.ServerSocket;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.sql.SQLException;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import tools.jackson.databind.JsonNode;

/// Runs the identity provider against the test database, with a bootstrapped client registering the other clients,
/// and users signing in to web apps with a stub upstream provider.
@Tag("database")
public class IdentityProviderTest {

  /// The URL the identity provider is served at, so the OpenID Connect client finds it by discovery
  private static URI issuer;
  private static final URI appRedirectUri = URI.create("https://app.example.com/callback");
  private static UpstreamStub upstream;
  /// The values of the cookies the identity provider has set, to check that they don't enter the event log
  private static final List<String> cookieValues = new java.util.concurrent.CopyOnWriteArrayList<>();
  /// The authorization codes and tokens of the users signed in, to check that they don't enter the event log
  private static final List<String> userCredentials = new java.util.concurrent.CopyOnWriteArrayList<>();
  private static final String adminId = "admin";
  private static final String adminSecret = "the-secret-of-the-bootstrap-client";
  private static final Duration tokenLifetime = Duration.ofMinutes(5);
  private static final Tokens.Lifetimes lifetimes = new Tokens.Lifetimes(tokenLifetime, Duration.ofDays(1), null);
  /// An imported client with a hash made by Spring Security's BCryptPasswordEncoder when the test starts
  private static final String partnerSecret = "Please_hide_me!";
  private static final String partnerSubject = "merchantaggregator:6f1c2a9e-3b7d-4e58-9a0c-2d4b8e1f7a63";
  /// An imported client with a hash made once by BCryptPasswordEncoder
  private static final String legacySecret = "A_fixed_secret_of_an_imported_client";
  private static final String legacyHash = "$2a$10$Uekj8xXissq6Wy3fUSUOW.epdfkVAf3.uY6/DkL8L43gfnvmTrB82";
  private static final String legacySubject = "https://wallet.example.com/provider/example";

  private static final String schema = UUID.randomUUID().toString();
  private static HttpInbox inbox;
  private static StateMachine stateMachine;
  private static HttpServer.Listening server;
  private static String adminToken;
  private static String partnerHash;
  private static List<ImportedClient> importedClients;
  /// The keys of the identity provider, to sign tokens it doesn't issue, e.g. of tokens issued before a change
  private static Keys signingKeys;

  @BeforeAll
  public static void setUp() throws Exception {
    partnerHash = new BCryptPasswordEncoder().encode(partnerSecret);
    assertThat(partnerHash).startsWith("$2a$10$");
    importedClients = importedClients(partnerHash);
    upstream = new UpstreamStub();
    int port;
    try (var socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    }
    issuer = URI.create("http://localhost:" + port);
    // The only provider, of UPSTREAM_ISSUER, as configured before there could be several
    var upstreamConfig = new Config.Upstream(null, null, URI.create(upstream.issuer()), UpstreamStub.clientId, UpstreamStub.clientSecret, "openid email profile", true);
    inbox = Inbox.inbox(
        lifetimes,
        signingKeys = new Keys(Keys.generate(), issuer, Clock.systemUTC()),
        List.of(IdentityProvider.upstream(upstreamConfig, issuer)),
        importedClients.stream().collect(java.util.stream.Collectors.toMap(ImportedClient::clientId, ImportedClient::secretHash)),
        new JdkHttpClient()
    );
    stateMachine = Init.stateMachine(schema, inbox.entityTypes());
    IdentityProvider.bootstrap(stateMachine, inbox, new BootstrapClient(adminId, adminSecret));
    IdentityProvider.importClients(stateMachine, inbox, importedClients);
    server = IdentityProvider.serve(stateMachine, inbox, port);
    adminToken = json(token(adminId, adminSecret, "grant_type=client_credentials")).get("access_token").asString();
  }

  @AfterAll
  public static void tearDown() throws Exception {
    server.close();
    upstream.close();
    stateMachine.close();
  }

  @Test
  public void whenBootstrappedAgainThenExistingClientIsKept() throws Exception {
    assertThatNoException().isThrownBy(() -> IdentityProvider.bootstrap(stateMachine, inbox, new BootstrapClient(adminId, "another-secret-of-the-bootstrap-client")));
    assertThat(token(adminId, adminSecret, "grant_type=client_credentials").statusCode()).isEqualTo(200);
  }

  @Test
  public void whenTokenRequestedThenSignedAccessTokenWithAllScopesOfClient() throws Exception {
    HttpResponse<String> response = token(adminId, adminSecret, "grant_type=client_credentials");

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.headers().firstValue("Cache-Control")).hasValue("no-store");
    JsonNode body = json(response);
    assertThat(body.get("token_type").asString()).isEqualTo("Bearer");
    assertThat(body.get("expires_in").asLong()).isEqualTo(tokenLifetime.toSeconds());
    assertThat(body.get("scope").asString()).isEqualTo(Clients.RegistrationScope);
    SignedJWT jwt = SignedJWT.parse(body.get("access_token").asString());
    assertThat(jwt.getHeader().getType()).isEqualTo(new JOSEObjectType("at+jwt"));
    RSAKey publicKey = (RSAKey) JWKSet.parse(get("/.well-known/jwks.json").body()).getKeyByKeyId(jwt.getHeader().getKeyID());
    assertThat(publicKey.isPrivate()).isFalse();
    assertThat(jwt.verify(new RSASSAVerifier(publicKey))).isTrue();
    JWTClaimsSet claims = jwt.getJWTClaimsSet();
    assertThat(claims.getIssuer()).isEqualTo(issuer.toString());
    assertThat(claims.getSubject()).isEqualTo(adminId);
    assertThat(claims.getStringClaim("client_id")).isEqualTo(adminId);
    assertThat(claims.getStringClaim("scope")).isEqualTo(Clients.RegistrationScope);
    assertThat(UUID.fromString(claims.getJWTID())).isNotNull();
    assertThat(Duration.between(claims.getIssueTime().toInstant(), claims.getExpirationTime().toInstant())).isEqualTo(tokenLifetime);
  }

  @Test
  public void whenClientRegisteredThenItGetsTokensForItsScopes() throws Exception {
    String secret = register("orders", "orders:read orders:write");

    JsonNode all = json(token("orders", secret, "grant_type=client_credentials"));
    assertThat(all.get("scope").asString()).isEqualTo("orders:read orders:write");
    JsonNode some = json(token("orders", secret, "grant_type=client_credentials&scope=orders%3Aread"));
    assertThat(some.get("scope").asString()).isEqualTo("orders:read");
    assertThat(SignedJWT.parse(some.get("access_token").asString()).getJWTClaimsSet().getStringClaim("scope")).isEqualTo("orders:read");
  }

  @Test
  public void whenClientRegisteredWithSubjectThenItIsTheSubjectOfItsTokens() throws Exception {
    String subject = "merchantaggregator:6f1c2a9e-3b7d-4e58-9a0c-2d4b8e1f7a63";
    HttpResponse<String> response = registration("aggregator", "a", subject, adminToken);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(json(response).get("subject").asString()).isEqualTo(subject);

    JWTClaimsSet claims = claims(json(token("aggregator", json(response).get("client_secret").asString(), "grant_type=client_credentials")));

    assertThat(claims.getSubject()).isEqualTo(subject);
    assertThat(claims.getStringClaim("client_id")).isEqualTo("aggregator");
  }

  @Test
  public void whenClientRegisteredWithoutSubjectThenClientIdIsTheSubjectOfItsTokens() throws Exception {
    HttpResponse<String> response = registration("subjectless", "a");
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(json(response).has("subject")).isFalse();

    JWTClaimsSet claims = claims(json(token("subjectless", json(response).get("client_secret").asString(), "grant_type=client_credentials")));

    assertThat(claims.getSubject()).isEqualTo("subjectless");
    assertThat(claims.getStringClaim("client_id")).isEqualTo("subjectless");
  }

  @Test
  public void whenSubjectIsInvalidThenBadRequest() throws Exception {
    for (String subject : List.of("", "   ", "a\nb", "a\u0000b", "x".repeat(Clients.maxSubjectLength + 1)))
      assertThat(registration("invalid-subject", "a", subject, adminToken).statusCode()).as("subject %s", subject).isEqualTo(400);
    // A subject of null is no subject (see whenRegistrationHasNullMembersThenTheyAreAbsent)
    String body = "{\"client_id\":\"invalid-subject\",\"scope\":\"a\",\"subject\":42}";
    assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), body).statusCode()).as(body).isEqualTo(400);
    // The client id is not taken by the rejected registrations
    assertThat(registration("invalid-subject", "a", "x".repeat(Clients.maxSubjectLength), adminToken).statusCode()).isEqualTo(201);
  }

  @Test
  public void whenRegistrarHasSubjectThenItRegistersClientsAsItsClientId() throws Exception {
    String subject = "https://wallet.example.com/provider/registrar";
    HttpResponse<String> registered = registration("registrar", Clients.RegistrationScope, subject, adminToken);
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    JsonNode tokenResponse = json(token("registrar", json(registered).get("client_secret").asString(), "grant_type=client_credentials"));
    assertThat(claims(tokenResponse).getSubject()).isEqualTo(subject);

    HttpResponse<String> response = registration("registered-by-registrar", "a", null, tokenResponse.get("access_token").asString());

    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(eventLog()).contains("\"registeredBy\":\"registrar\"");
  }

  @Test
  public void whenImportedClientAuthenticatesThenItGetsTokensWithItsSubjectAndScopes() throws Exception {
    HttpResponse<String> response = token("partner", partnerSecret, "grant_type=client_credentials");

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(json(response).get("scope").asString()).isEqualTo("payments:read payments:write");
    JWTClaimsSet claims = claims(json(response));
    assertThat(claims.getSubject()).isEqualTo(partnerSubject);
    assertThat(claims.getStringClaim("client_id")).isEqualTo("partner");
    assertThat(claims.getStringClaim("scope")).isEqualTo("payments:read payments:write");
  }

  @Test
  public void whenImportedClientHasFixedSpringHashAndNoScopeThenItGetsTokensWithoutScopes() throws Exception {
    HttpResponse<String> response = token("legacy", legacySecret, "grant_type=client_credentials");

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JWTClaimsSet claims = claims(json(response));
    assertThat(claims.getSubject()).isEqualTo(legacySubject);
    assertThat(claims.getStringClaim("client_id")).isEqualTo("legacy");
    assertThat(claims.getStringClaim("scope")).isEmpty();
    assertThat(token("legacy", legacySecret, "grant_type=client_credentials&scope=a").statusCode()).isEqualTo(400);
  }

  @Test
  public void whenImportedClientHasWrongSecretThenInvalidClient() throws Exception {
    assertInvalidClient(token("partner", "wrong-secret", "grant_type=client_credentials"));
    assertInvalidClient(token("legacy", partnerSecret, "grant_type=client_credentials"));
    // The BCrypt hash is not a secret
    assertInvalidClient(token("partner", partnerHash, "grant_type=client_credentials"));
    assertInvalidClient(token("legacy", legacyHash, "grant_type=client_credentials"));
  }

  @Test
  public void whenImportedAgainThenRegisteredClientsAreKept() throws Exception {
    String otherHash = new BCryptPasswordEncoder().encode("another-secret");

    assertThatNoException().isThrownBy(() -> IdentityProvider.importClients(stateMachine, inbox, importedClients(otherHash)));
    assertThatNoException().isThrownBy(() -> IdentityProvider.importClients(stateMachine, inbox, importedClients));

    assertThat(token("partner", partnerSecret, "grant_type=client_credentials").statusCode()).isEqualTo(200);
    assertThat(token("legacy", legacySecret, "grant_type=client_credentials").statusCode()).isEqualTo(200);
  }

  /// As when replicas start at the same time: one registers each client, and the others find its client id taken
  @Test
  public void whenImportedConcurrentlyThenEachClientIsRegisteredOnce() throws Exception {
    var clients = ImportedClients.parse(DataType.objectMapper.writeValueAsString(
        java.util.stream.IntStream.range(0, 5).mapToObj(i -> Map.of("client_id", "concurrent-" + i, "secret_hash", legacyHash)).toList()
    ), "test");
    try (var executor = java.util.concurrent.Executors.newFixedThreadPool(4)) {
      var imports = java.util.stream.IntStream.range(0, 4)
          .mapToObj(_ -> executor.submit(() -> IdentityProvider.importClients(stateMachine, inbox, clients)))
          .toList();
      for (var i : imports)
        i.get();
    }
    for (int i = 0; i < 5; i++)
      assertThat(registration("concurrent-" + i, "a").statusCode()).isEqualTo(409);
  }

  @Test
  public void credentialsAreNotInTheEventLog() throws Exception {
    String secret = register("discreet", "a");
    String token = json(token("discreet", secret, "grant_type=client_credentials")).get("access_token").asString();
    String webAppSecret = registerWebApp("discreet-app");
    String verifier = Secrets.generate();
    String code = signIn("discreet-app", "openid email profile", verifier);
    JsonNode userTokens = json(redeem("discreet-app", webAppSecret, code, verifier));
    assertThat(userInfo(userTokens.get("access_token").asString()).statusCode()).isEqualTo(200);

    String eventLog = eventLog();

    // The claims of the user are there
    assertThat(eventLog).contains("ada@example.com");
    for (String credential : List.of(code, verifier, webAppSecret, userTokens.get("access_token").asString(), userTokens.get("id_token").asString(), UpstreamStub.clientSecret))
      assertThat(eventLog).doesNotContain(credential);
    assertThat(cookieValues).isNotEmpty();
    for (String credential : cookieValues)
      assertThat(eventLog).doesNotContain(credential);
    for (String credential : upstream.issuedCodes)
      assertThat(eventLog).doesNotContain(credential);
    for (String credential : userCredentials)
      assertThat(eventLog).doesNotContain(credential);

    // The event log is readable: the hash of the secret is there
    assertThat(eventLog).contains(Secrets.hash(secret));
    assertThat(eventLog)
        .doesNotContain(secret)
        .doesNotContain(adminSecret)
        .doesNotContain(basic("discreet", secret).substring("Basic ".length()))
        .doesNotContain(token)
        .doesNotContain(adminToken)
        .doesNotContain(partnerSecret)
        .doesNotContain(partnerHash)
        .doesNotContain(legacySecret)
        .doesNotContain(legacyHash);
  }

  @Test
  public void requestsAnsweredAtOnceAreNotStored() throws Exception {
    int events = eventLog().split("\n").length;

    assertThat(get("/health").statusCode()).isEqualTo(200);
    assertThat(get("/.well-known/jwks.json").statusCode()).isEqualTo(200);
    assertThat(get("/unknown").statusCode()).isEqualTo(404);
    assertThat(get("/token").statusCode()).isEqualTo(405);
    assertThat(post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"), "grant_type=client_credentials").statusCode()).isEqualTo(401);
    assertThat(post("/token", Map.of("Content-Type", "text/plain"), "grant_type=client_credentials").statusCode()).isEqualTo(400);
    assertThat(post("/clients", Map.of("Content-Type", "application/json"), "{}").statusCode()).isEqualTo(401);
    // A scheme with only whitespace after it is no token, as the authorizers find
    assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer    "), "{}").statusCode()).isEqualTo(401);
    assertThat(send(HttpRequest.newBuilder(uri("/userinfo")).header("Authorization", "Bearer    ").GET().build()).statusCode()).isEqualTo(401);
    assertThat(send(HttpRequest.newBuilder(uri("/userinfo")).header("Authorization", "DPoP    ").GET().build()).statusCode()).isEqualTo(401);
    // Several Authorization headers are an invalid request, answered with the challenges of both schemes
    var several = send(HttpRequest.newBuilder(uri("/userinfo")).header("Authorization", "Bearer a").header("Authorization", "DPoP b").GET().build());
    assertThat(several.statusCode()).isEqualTo(400);
    assertThat(several.headers().firstValue("WWW-Authenticate").orElseThrow())
        .startsWith("Bearer ")
        .contains("error=\"invalid_request\"", ", DPoP ", "algs=\"RS256 PS256 ES256\"");

    assertThat(eventLog().split("\n").length).isEqualTo(events);
  }

  /// A request to the token endpoint without client authentication is answered at once as RFC 6749 says, and not stored
  @Test
  public void unauthenticatedRequestRefusedAtTheTokenEndpointIsNotStored() throws Exception {
    int events = eventLog().split("\n").length;

    var withoutBasic = post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"), "grant_type=client_credentials");
    assertThat(withoutBasic.statusCode()).isEqualTo(401);
    assertThat(withoutBasic.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).startsWith("Basic realm="));
    assertThat(withoutBasic.headers().firstValue("Cache-Control")).hasValue("no-store");
    assertThat(json(withoutBasic).get("error").asString()).isEqualTo("invalid_client");
    var secretInBody = post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"), "grant_type=client_credentials&client_id=c&client_secret=s3cr3t-in-body");
    assertThat(secretInBody.statusCode()).isEqualTo(400);
    assertThat(json(secretInBody).get("error").asString()).isEqualTo("invalid_request");

    assertThat(eventLog().split("\n").length).isEqualTo(events);
    assertThat(eventLog()).doesNotContain("s3cr3t-in-body");
  }

  /// A request with client authentication refused at the token endpoint is a token request of its own, which is
  /// refused, without its secrets
  @Test
  public void authenticatedRequestRefusedAtTheTokenEndpointIsRecordedWithoutItsSecret() throws Exception {
    var secretInBody = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", basic("refused-client", "s3cr3t-in-header")),
        "grant_type=client_credentials&client_secret=s3cr3t-in-body"
    );
    assertThat(secretInBody.statusCode()).isEqualTo(400);
    assertThat(json(secretInBody).get("error").asString()).isEqualTo("invalid_request");

    assertThat(eventLog())
        .contains("Clients must authenticate with one method only")
        .doesNotContain("s3cr3t-in-body")
        .doesNotContain(basic("refused-client", "s3cr3t-in-header").substring("Basic ".length()));
  }

  /// A token request whose body isn't declared a form is answered at once, and one with credentials in its query is
  /// stored without them
  @Test
  public void tokenRequestNotOfAFormIsStoredWithoutItsCredentials() throws Exception {
    var notAForm = post("/token", Map.of("Content-Type", "text/plain"), "grant_type=authorization_code&code=c0de-in-text&client_secret=s3cr3t-in-text");
    assertThat(notAForm.statusCode()).isEqualTo(400);
    var inQuery = post("/token?client_secret=s3cr3t-in-query", Map.of("Content-Type", "application/x-www-form-urlencoded"), "grant_type=client_credentials");
    assertThat(inQuery.statusCode()).isEqualTo(401);

    assertThat(eventLog()).doesNotContain("c0de-in-text", "s3cr3t-in-text", "s3cr3t-in-query");
  }

  @Test
  public void theKeyOfTheRegistrationsOfTheIdentityProviderItselfIsMasked() throws Exception {
    // The bootstrap client and the imported clients are registered with it
    assertThat(eventLog()).contains("X-Idp-Internal:***");
  }

  @Test
  public void whenTokenRequestedByAccessTokenSupplierThenItGetsOne() throws Exception {
    String secret = register("supplied", "a b");
    var httpClient = new NettyHttpClient(new NettyHttpClientBuilder().responseTimeout(Duration.ofSeconds(10)).build());
    try (var supplier = new AccessTokenSupplier.Builder(httpClient, uri("/token")).clientCredentials("supplied", secret).scopes(List.of("b")).build()) {
      assertThat(SignedJWT.parse(supplier.get()).getJWTClaimsSet().getStringClaim("scope")).isEqualTo("b");
    }
  }

  @Test
  public void whenClientOfPrivateKeyJwtRequestsTokenByAccessTokenSupplierThenItGetsOne() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("supplied-signer", "a b", key, Map.of());
    var httpClient = new NettyHttpClient(new NettyHttpClientBuilder().responseTimeout(Duration.ofSeconds(10)).build());
    try (var supplier = new AccessTokenSupplier.Builder(httpClient, uri("/token"))
        .privateKeyJwt("supplied-signer", key.toJSONString(), issuer)
        .scopes(List.of("b"))
        .build()) {
      JWTClaimsSet claims = SignedJWT.parse(supplier.get()).getJWTClaimsSet();
      assertThat(claims.getSubject()).isEqualTo("supplied-signer");
      assertThat(claims.getStringClaim("scope")).isEqualTo("b");
    }
  }

  /// The supplier gets a token bound by DPoP, which the HTTP client sends with a proof for each request: the
  /// registration endpoint takes it, and the UserInfo endpoint verifies it and its proof, and then refuses it for want
  /// of the scope openid
  @Test
  public void whenAccessTokenSupplierBindsTokensByDPoPThenTheHttpClientSendsThemWithProofs() throws Exception {
    var tokenClient = new NettyHttpClient(new NettyHttpClientBuilder().responseTimeout(Duration.ofSeconds(10)).build());
    try (var supplier = new AccessTokenSupplier.Builder(tokenClient, uri("/token"))
        .clientCredentials(adminId, adminSecret)
        .scopes(List.of("client-registration"))
        .dpop()
        .build()) {
      String token = supplier.get();
      userCredentials.add(token);
      assertThat(SignedJWT.parse(token).getJWTClaimsSet().getJSONObjectClaim("cnf")).containsKey("jkt");
      var client = new NettyHttpClient(new NettyHttpClientBuilder().responseTimeout(Duration.ofSeconds(10)).build(), supplier);

      var registered = client.exchange(new com.github.thxmasj.backend.http.HttpRequest<>(
          com.github.thxmasj.backend.http.HttpRequest.Method.POST,
          uri("/clients"),
          com.github.thxmasj.backend.http.Headers.of("Content-Type", "application/json"),
          "{\"client_id\": \"registered-by-supplied-dpop\", \"scope\": \"a\"}".getBytes(UTF_8)
      ), Duration.ofSeconds(10)).block(Duration.ofSeconds(20));
      assertThat(registered.statusCode()).as(() -> new String(registered.body(), UTF_8)).isEqualTo(201);

      var userInfo = client.exchange(new com.github.thxmasj.backend.http.HttpRequest<>(
          com.github.thxmasj.backend.http.HttpRequest.Method.GET,
          uri("/userinfo")
      ), Duration.ofSeconds(10)).block(Duration.ofSeconds(20));
      assertThat(userInfo.statusCode()).isEqualTo(403);
      assertThat(userInfo.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v)
          .startsWith("DPoP ")
          .contains("error=\"insufficient_scope\""));
    }
  }

  @Test
  public void whenScopeExceedsClientThenInvalidScope() throws Exception {
    String secret = register("limited", "a");

    HttpResponse<String> response = token("limited", secret, "grant_type=client_credentials&scope=a+b");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_scope");
  }

  @Test
  public void whenSecretIsWrongThenInvalidClient() throws Exception {
    assertInvalidClient(token(adminId, "wrong-secret", "grant_type=client_credentials"));
  }

  @Test
  public void whenClientIsUnknownThenInvalidClient() throws Exception {
    assertInvalidClient(token("unknown", adminSecret, "grant_type=client_credentials"));
    assertInvalidClient(token(adminId, "wrong-secret", "grant_type=client_credentials"));

    // Answered alike, but the event log tells which
    assertThat(eventLog()).contains("The client is unknown", "The secret is wrong");
  }

  /// Many refused token requests may be an attempt to guess a secret, so each one is a warning for monitoring
  @Test
  public void whenTokenIsRefusedThenItsEventIsAWarning() {
    var refusals = Tokens.tokenRequest(lifetimes).transitions().get(EntityType.Begin).stream()
        .flatMap(transition -> transition.filters().stream())
        .map(filter -> filter.alternative().model())
        .filter(chosen -> chosen.eventType().equals(Tokens.TokenRefused))
        .toList();

    assertThat(refusals).isNotEmpty().allSatisfy(refusal -> assertThat(refusal.severity()).isEqualTo(Severity.Warning));
  }

  @Test
  public void whenNoClientAuthenticationThenInvalidClient() throws Exception {
    assertInvalidClient(post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"), "grant_type=client_credentials"));
  }

  @Test
  public void whenSecretHashIsForgedThenInvalidClient() throws Exception {
    var headers = Map.of(
        "Content-Type", "application/x-www-form-urlencoded",
        "Authorization", basic(adminId, "wrong-secret"),
        Inbox.SecretHashHeader, Secrets.hash(adminSecret)
    );
    assertInvalidClient(post("/token", headers, "grant_type=client_credentials"));
  }

  @Test
  public void whenSecretInBodyThenInvalidRequest() throws Exception {
    var response = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded"),
        "grant_type=client_credentials&client_id=" + adminId + "&client_secret=" + adminSecret
    );
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_request");
  }

  @Test
  public void whenGrantTypeIsNotClientCredentialsThenUnsupportedGrantType() throws Exception {
    var response = token(adminId, adminSecret, "grant_type=password&username=a&password=b");
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("unsupported_grant_type");
  }

  @Test
  public void whenParameterIsRepeatedThenInvalidRequest() throws Exception {
    var response = token(adminId, adminSecret, "grant_type=client_credentials&scope=a&scope=b");
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_request");
  }

  @Test
  public void whenRegisteringWithoutTokenThenUnauthorized() throws Exception {
    var response = post("/clients", Map.of("Content-Type", "application/json", Inbox.InternalHeader, "a-guess", Inbox.RegisteredByHeader, adminId, Inbox.SecretHashHeader, Secrets.hash("forged")), "{\"client_id\":\"x\",\"scope\":\"a\"}");
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).startsWith("Bearer"));
  }

  @Test
  public void whenRegisteringWithInvalidTokenThenUnauthorized() throws Exception {
    String forged = new Keys(Keys.generate(), issuer, Clock.systemUTC()).sign(new Tokens.IssuedToken(
        UUID.randomUUID().toString(), adminId, adminId, Clients.RegistrationScope, Instant.now().getEpochSecond(), Instant.now().getEpochSecond() + 300, null, null, null, null
    ));
    var response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + forged), "{\"client_id\":\"x\",\"scope\":\"a\"}");
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).contains("error=\"invalid_token\""));
  }

  @Test
  public void whenRegisteringWithoutRegistrationScopeThenForbidden() throws Exception {
    String secret = register("ordinary", "a");
    String token = json(token("ordinary", secret, "grant_type=client_credentials")).get("access_token").asString();

    var response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + token), "{\"client_id\":\"x\",\"scope\":\"a\"}");

    assertThat(response.statusCode()).isEqualTo(403);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).contains("error=\"insufficient_scope\""));
  }

  @Test
  public void whenClientIdIsTakenThenConflict() throws Exception {
    String secret = register("taken", "a");

    var response = registration("taken", "b");

    assertThat(response.statusCode()).isEqualTo(409);
    assertThat(json(token("taken", secret, "grant_type=client_credentials")).get("scope").asString()).isEqualTo("a");
  }

  @Test
  public void whenRegistrationIsInvalidThenBadRequest() throws Exception {
    assertThat(registration("not valid", "a").statusCode()).isEqualTo(400);
    assertThat(registration("valid", "").statusCode()).isEqualTo(400);
  }

  @Test
  public void whenMetadataRequestedThenItDescribesTheIssuer() throws Exception {
    JsonNode metadata = json(get("/.well-known/oauth-authorization-server"));
    assertThat(metadata.get("issuer").asString()).isEqualTo(issuer.toString());
    assertThat(metadata.get("token_endpoint").asString()).isEqualTo(issuer + "/token");
    assertThat(metadata.get("jwks_uri").asString()).isEqualTo(issuer + "/.well-known/jwks.json");
    assertThat(metadata.get("token_endpoint_auth_methods_supported").toString()).isEqualTo("[\"client_secret_basic\",\"private_key_jwt\",\"none\"]");
    assertThat(metadata.get("token_endpoint_auth_signing_alg_values_supported").toString()).isEqualTo("[\"RS256\",\"PS256\",\"ES256\"]");
    assertThat(metadata.get("dpop_signing_alg_values_supported").toString()).isEqualTo("[\"RS256\",\"PS256\",\"ES256\"]");
  }

  // Clients authenticating with private_key_jwt

  @Test
  public void whenClientRegisteredWithPrivateKeyJwtThenItGetsTokensWithAssertionsAndHasNoSecret() throws Exception {
    RSAKey key = rsaKey();
    HttpResponse<String> response = registerPrivateKeyJwt("signer", "a b", key, Map.of());
    JsonNode body = json(response);
    assertThat(body.get("token_endpoint_auth_method").asString()).isEqualTo("private_key_jwt");
    assertThat(body.has("client_secret")).isFalse();
    assertThat(body.has("client_secret_expires_at")).isFalse();
    assertThat(JWKSet.parse(body.get("jwks").toString()).getKeys()).singleElement().satisfies(k -> {
      assertThat(k.isPrivate()).isFalse();
      assertThat(k.getKeyID()).isEqualTo(key.getKeyID());
    });

    HttpResponse<String> token = assertedToken(assertion("signer", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials&scope=b");

    assertThat(token.statusCode()).as(token.body()).isEqualTo(200);
    JWTClaimsSet claims = claims(json(token));
    assertThat(claims.getSubject()).isEqualTo("signer");
    assertThat(claims.getStringClaim("client_id")).isEqualTo("signer");
    assertThat(claims.getStringClaim("scope")).isEqualTo("b");
  }

  @Test
  public void whenAssertionIsSignedWithPs256OrEs256ThenItAuthenticates() throws Exception {
    RSAKey rsa = rsaKey();
    registerPrivateKeyJwt("pss-signer", "a", rsa, Map.of());
    assertThat(assertedToken(assertion("pss-signer", rsa, JWSAlgorithm.PS256, issuer.toString(), 60), "grant_type=client_credentials").statusCode()).isEqualTo(200);

    ECKey ec = new ECKeyGenerator(Curve.P_256).keyIDFromThumbprint(true).generate();
    registerPrivateKeyJwt("ec-signer", "a", ec, Map.of());
    assertThat(assertedToken(assertion("ec-signer", ec, JWSAlgorithm.ES256, issuer.toString(), 60), "grant_type=client_credentials").statusCode()).isEqualTo(200);
  }

  @Test
  public void whenAssertionIsMadeByNimbusThenItAuthenticates() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("nimbus-signer", "a", key, Map.of());
    // With the issuer as the audience, as RFC 10070 requires, rather than the token endpoint
    var claims = new JWTAuthenticationClaimsSet(new ClientID("nimbus-signer"), new Audience(issuer.toString()));
    var authentication = new PrivateKeyJWT(claims, JWSAlgorithm.RS256, key.toRSAPrivateKey(), key.getKeyID(), null);
    var request = new TokenRequest.Builder(uri("/token"), authentication, new com.nimbusds.oauth2.sdk.ClientCredentialsGrant()).build().toHTTPRequest();

    var response = request.send();

    assertThat(response.getStatusCode()).as(response.getBody()).isEqualTo(200);
  }

  /// Assertions of client libraries which make them valid for longer than a few minutes are accepted, e.g. those of MSAL
  /// for 10 minutes and of Authlib for an hour
  @Test
  public void whenAssertionIsValidForAnHourThenItAuthenticates() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("long-lived", "a", key, Map.of());

    assertThat(assertedToken(assertion("long-lived", key, JWSAlgorithm.RS256, issuer.toString(), 600), "grant_type=client_credentials").statusCode()).isEqualTo(200);
    assertThat(assertedToken(assertion("long-lived", key, JWSAlgorithm.RS256, issuer.toString(), 3600), "grant_type=client_credentials").statusCode()).isEqualTo(200);
  }

  /// Clients should give an assertion the explicit type of RFC 10070, and those which don't, or give it the generic type
  /// of a JWT, are accepted, while one of another explicit type is a JWT made for something else
  @Test
  public void whenAssertionHasExplicitTypeThenOnlyThatOfClientAuthenticationIsAccepted() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("typed", "a", key, Map.of());
    for (String type : List.of("client-authentication+jwt", "application/client-authentication+jwt", "JWT", "jwt", "application/jwt"))
      assertThat(assertedToken(signed(key, JWSAlgorithm.RS256, type, assertionClaims("typed", issuer.toString(), Instant.now().plusSeconds(60)).build()), "grant_type=client_credentials").statusCode()).as(type).isEqualTo(200);
    for (String type : List.of("at+jwt", "dpop+jwt"))
      assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, type, assertionClaims("typed", issuer.toString(), Instant.now().plusSeconds(60)).build()), "grant_type=client_credentials"));
    assertThat(eventLog()).contains("The typ of the client assertion is not client-authentication+jwt or JWT");
  }

  /// An assertion can be used once: one used again is refused as a failed client authentication, RFC 7523 section 3
  @Test
  public void whenAssertionIsUsedAgainThenInvalidClient() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("once", "a", key, Map.of());
    String assertion = assertion("once", key, JWSAlgorithm.RS256, issuer.toString(), 60);

    assertThat(assertedToken(assertion, "grant_type=client_credentials").statusCode()).isEqualTo(200);
    assertAssertionRefused(assertedToken(assertion, "grant_type=client_credentials"));

    // The assertion is masked in the request stored, and the reuse is told the event log, by an event of its own
    assertThat(eventLog()).doesNotContain(assertion).contains("The client assertion was used before");
    assertThat(Tokens.ClientAssertionReused.name()).isEqualTo("Client assertion reused");
  }

  @Test
  public void whenAssertionIsInvalidThenInvalidClientWhateverIsWrong() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("strict-signer", "a", key, Map.of());
    Instant now = Instant.now();
    var valid = assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(60));

    // Signed with another key, for another audience, for the token endpoint or for others too (the audience injection
    // which RFC 10070 prevents), expired, valid too long, valid only later, without a jti, by another client
    // than its subject
    assertAssertionRefused(assertedToken(signed(rsaKey(), JWSAlgorithm.RS256, valid.build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, valid.audience("https://elsewhere.example.com").build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, valid.audience(issuer + "/token").build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, valid.audience(List.of(issuer.toString(), "https://elsewhere.example.com")).build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.minusSeconds(30)).build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(7200)).build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(60)).notBeforeTime(Date.from(now.plusSeconds(50))).build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(60)).jwtID(null).build()), "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(60)).subject("signer").build()), "grant_type=client_credentials"));
    // An HMAC signed with the public key as its secret, which only a verifier of the algorithm of the JWT accepts
    var hmac = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), valid.audience(issuer.toString()).build());
    hmac.sign(new MACSigner(Secrets.hash(key.toPublicJWK().toJSONString()) + Secrets.hash("padding")));
    assertAssertionRefused(assertedToken(hmac.serialize(), "grant_type=client_credentials"));
    // With a time which isn't one, which isn't taken as missing, and is refused at once as Nimbus doesn't parse it
    for (String claim : List.of("nbf", "iat"))
      assertAssertionRefused(assertedToken(signed(key, JWSAlgorithm.RS256, assertionClaims("strict-signer", issuer.toString(), now.plusSeconds(60)).claim(claim, "tomorrow").build()), "grant_type=client_credentials"));
    // Not a JWT at all
    assertAssertionRefused(assertedToken("not-a-jwt", "grant_type=client_credentials"));

    // The client is told nothing but that the authentication failed, and the event log what was wrong
    assertThat(eventLog()).contains(
        "The client assertion is not signed by a key of the client",
        "The audience of the client assertion is not the issuer alone",
        "The client assertion has expired",
        "The client assertion is valid for longer than 60 minutes",
        "The client assertion is not valid yet",
        "The jti of the client assertion is missing"
    );
    // Of another type
    var wrongType = post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"),
        "grant_type=client_credentials&client_assertion_type=urn%3Aexample&client_assertion=" + assertion("strict-signer", key, JWSAlgorithm.RS256, issuer.toString(), 60));
    assertThat(wrongType.statusCode()).isEqualTo(400);
    assertThat(json(wrongType).get("error").asString()).isEqualTo("invalid_request");
  }

  /// A request refused after its client assertion was checked is stored as one with a client assertion, whatever it is
  /// refused for
  @Test
  public void whenAssertedRequestIsRefusedThenTheRefusalTellsItHadAnAssertion() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("forgetful", "a", key, Map.of());

    var response = assertedToken(assertion("forgetful", key, JWSAlgorithm.RS256, issuer.toString(), 60), "scope=a");
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error_description").asString()).isEqualTo("grant_type is missing");
    assertThat(eventLog()).contains("\"clientId\":\"forgetful\",\"error\":\"invalid_request\",\"description\":\"grant_type is missing\",\"assertion\":true");
    // Also when the state machine refuses it, after the client is authenticated
    var scope = assertedToken(assertion("forgetful", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials&scope=b");
    assertThat(json(scope).get("error").asString()).isEqualTo("invalid_scope");
    var grant = assertedToken(assertion("forgetful", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=authorization_code&code=unknown&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8));
    assertThat(json(grant).get("error").asString()).isEqualTo("unauthorized_client");
    assertThat(eventLog()).contains(
        "\"clientId\":\"forgetful\",\"error\":\"invalid_scope\",\"description\":\"The requested scope exceeds the scope of the client\",\"assertion\":true",
        "\"clientId\":\"forgetful\",\"error\":\"unauthorized_client\",\"description\":\"The client may not use the authorization_code grant\",\"assertion\":true"
    );
  }

  /// A client authenticates with the method it is registered with only
  @Test
  public void whenClientAuthenticatesWithAnotherMethodThanItsOwnThenInvalidClient() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("keyed", "a", key, Map.of());
    String secret = register("secretive", "a");

    assertInvalidClient(token("keyed", "any-secret", "grant_type=client_credentials"));
    assertAssertionRefused(assertedToken(assertion("secretive", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials"));
    // Both at once are an invalid request, RFC 6749 section 2.3
    var both = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", basic("secretive", secret)),
        "grant_type=client_credentials&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8) + "&client_assertion=" + assertion("keyed", key, JWSAlgorithm.RS256, issuer.toString(), 60)
    );
    assertThat(both.statusCode()).isEqualTo(400);
    assertThat(json(both).get("error").asString()).isEqualTo("invalid_request");
    // Also with an Authorization header which isn't Basic credentials of a client, e.g. an empty secret or a bearer
    // token, which isn't taken as no header
    for (String authorization : List.of(basic("keyed", ""), "Basic not-base64!", "Bearer " + adminToken)) {
      var withHeader = post(
          "/token",
          Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", authorization),
          "grant_type=client_credentials&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8) + "&client_assertion=" + assertion("keyed", key, JWSAlgorithm.RS256, issuer.toString(), 60)
      );
      assertThat(withHeader.statusCode()).as(authorization).isEqualTo(400);
      assertThat(json(withHeader).get("error_description").asString()).isEqualTo("Clients must authenticate with one method only");
    }
    // And with a secret in the form, which is a token request of the client of the assertion, refused without its secret
    var withSecret = assertedToken(assertion("keyed", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials&client_secret=s3cr3t-with-assertion");
    assertThat(withSecret.statusCode()).isEqualTo(400);
    assertThat(json(withSecret).get("error_description").asString()).isEqualTo("Clients must authenticate with one method only");
    assertThat(eventLog()).doesNotContain("s3cr3t-with-assertion");
    // Also when the assertion is missing, so that the request is answered at once
    var secretWithoutAssertion = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded"),
        "grant_type=client_credentials&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8) + "&client_secret=s3cr3t"
    );
    assertThat(secretWithoutAssertion.statusCode()).isEqualTo(400);
    assertThat(json(secretWithoutAssertion).get("error").asString()).isEqualTo("invalid_request");
    // A missing assertion is a missing parameter, RFC 6749 section 5.2
    var withoutAssertion = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded"),
        "grant_type=client_credentials&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8)
    );
    assertThat(withoutAssertion.statusCode()).isEqualTo(400);
    assertThat(json(withoutAssertion).get("error").asString()).isEqualTo("invalid_request");
    assertThat(json(withoutAssertion).get("error_description").asString()).isEqualTo("client_assertion is missing");
    // A client authenticating with another method than its own is told the event log
    assertThat(eventLog()).contains(
        "The client authenticates with private_key_jwt, not with a secret",
        "The client authenticates with a secret, not with a client assertion"
    );
  }

  /// Many clients set a key id in their assertions, also when their key was registered without one
  @Test
  public void whenKeyHasNoKeyIdThenAssertionWithAnyKeyIdIsVerifiedWithIt() throws Exception {
    RSAKey key = new RSAKeyGenerator(2048).generate();
    registerPrivateKeyJwt("kid-less", "a", key, Map.of());
    RSAKey withKeyId = new RSAKey.Builder(key).keyID("set-by-the-library").build();

    assertThat(assertedToken(assertion("kid-less", withKeyId, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials").statusCode()).isEqualTo(200);
    assertThat(assertedToken(assertion("kid-less", key, JWSAlgorithm.RS256, issuer.toString(), 60), "grant_type=client_credentials").statusCode()).isEqualTo(200);
  }

  @Test
  public void whenWebAppRedeemsCodeWithAssertionThenItGetsTokens() throws Exception {
    RSAKey key = rsaKey();
    var body = new LinkedHashMap<String, Object>();
    body.put("client_id", "keyed-app");
    body.put("grant_types", List.of("authorization_code"));
    body.put("redirect_uris", List.of(appRedirectUri.toString()));
    body.put("token_endpoint_auth_method", "private_key_jwt");
    body.put("jwks", DataType.objectMapper.readTree(new JWKSet(key.toPublicJWK()).toString()));
    HttpResponse<String> registered = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(body));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String code = signIn("keyed-app", "openid", null);
    String form = "grant_type=authorization_code&code=" + code + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8);

    // A wrong assertion doesn't use up the code
    assertAssertionRefused(assertedToken(assertion("keyed-app", rsaKey(), JWSAlgorithm.RS256, issuer.toString(), 60), form));
    String assertion = assertion("keyed-app", key, JWSAlgorithm.RS256, issuer.toString(), 60);
    // Nor does a grant the client may not use, which is refused before the assertion is claimed
    HttpResponse<String> unauthorized = assertedToken(assertion, "grant_type=client_credentials");
    assertThat(unauthorized.statusCode()).isEqualTo(400);
    assertThat(json(unauthorized).get("error").asString()).isEqualTo("unauthorized_client");
    HttpResponse<String> response = assertedToken(assertion, form);

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(json(response).has("id_token")).isTrue();
    // Nor can the assertion redeem another code
    assertAssertionRefused(assertedToken(assertion, "grant_type=authorization_code&code=" + signIn("keyed-app", "openid", null) + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8)));
  }

  /// Many clients of dynamic client registration send every member of the metadata they know, with null for those they
  /// have no value for
  @Test
  public void whenRegistrationHasNullMembersThenTheyAreAbsent() throws Exception {
    var response = post(
        "/clients",
        Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken),
        "{\"client_id\":\"nulls\",\"scope\":null,\"subject\":null,\"grant_types\":null,\"redirect_uris\":null,\"token_endpoint_auth_method\":null,\"jwks\":null,\"jwks_uri\":null,\"client_secret\":null,\"claims\":null}"
    );
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(json(response).get("token_endpoint_auth_method").asString()).isEqualTo("client_secret_basic");
    assertThat(json(response).get("client_secret").asString()).isNotEmpty();
  }

  @Test
  public void whenPrivateKeyJwtRegistrationIsInvalidThenBadRequest() throws Exception {
    String publicKeys = new JWKSet(rsaKey().toPublicJWK()).toString();
    String privateKeys = new JWKSet(rsaKey()).toString(false);
    String smallKey = new JWKSet(new RSAKeyGenerator(1024, true).generate().toPublicJWK()).toString();
    String ecKeyOfRsaAlgorithm = new JWKSet(new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.RS256).generate().toPublicJWK()).toString();
    String rsaKeyOfEcAlgorithm = new JWKSet(new RSAKeyGenerator(2048).algorithm(JWSAlgorithm.ES256).generate().toPublicJWK()).toString();
    String twoKeysWithoutIds = new JWKSet(List.of(new RSAKeyGenerator(2048).generate().toPublicJWK(), new RSAKeyGenerator(2048).generate().toPublicJWK())).toString();
    // Keys which make verifying a signature slow: a modulus of more than 4096 bits, or a large public exponent
    RSAKey usual = rsaKey();
    String largeModulus = new JWKSet(new RSAKey.Builder(Base64URL.encode(BigInteger.ONE.shiftLeft(4200).add(BigInteger.ONE)), usual.getPublicExponent()).build()).toString();
    String largeExponent = new JWKSet(new RSAKey.Builder(usual.getModulus(), Base64URL.encode(BigInteger.ONE.shiftLeft(40).add(BigInteger.ONE))).build()).toString();
    String encryptionKey = new JWKSet(new RSAKeyGenerator(2048).keyOperations(Set.of(KeyOperation.ENCRYPT)).generate().toPublicJWK()).toString();
    for (String invalid : List.of(
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\"}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + privateKeys + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + smallKey + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + twoKeysWithoutIds + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + ecKeyOfRsaAlgorithm + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + rsaKeyOfEcAlgorithm + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + encryptionKey + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + largeModulus + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":" + largeExponent + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks\":{\"keys\":[]}}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks_uri\":\"https://client.example.com/jwks\"}",
        "{\"client_id\":\"bad-keys\",\"jwks\":" + publicKeys + "}",
        "{\"client_id\":\"bad-keys\",\"token_endpoint_auth_method\":\"client_secret_post\"}",
        "{\"client_id\":\"bad-keys\",\"client_secret\":\"chosen\"}"
    ))
      assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), invalid).statusCode()).as(invalid).isEqualTo(400);
  }

  // Claims of clients

  @Test
  public void whenClientRegisteredWithClaimsThenTheyAreInItsAccessTokens() throws Exception {
    var claims = new LinkedHashMap<String, Object>();
    claims.put("country", "SE");
    var organisation = new LinkedHashMap<String, Object>();
    organisation.put("id", "123456789");
    organisation.put("name", "Example AB");
    claims.put("organisation", organisation);
    claims.put("tags", List.of("reader"));
    HttpResponse<String> response = registerPrivateKeyJwt("swedish", "a", rsaKey(), claims);
    assertThat(json(response).get("claims").toString()).isEqualTo("{\"country\":\"SE\",\"organisation\":{\"id\":\"123456789\",\"name\":\"Example AB\"},\"tags\":[\"reader\"]}");
    var body = Map.of("client_id", "norwegian", "scope", "a", "claims", Map.of("country", "NO"));
    HttpResponse<String> registered = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(body));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);

    JWTClaimsSet token = claims(json(token("norwegian", json(registered).get("client_secret").asString(), "grant_type=client_credentials")));

    assertThat(token.getStringClaim("country")).isEqualTo("NO");
    assertThat(token.getSubject()).isEqualTo("norwegian");
  }

  @Test
  public void whenClaimsAreReservedOrNotAnObjectThenBadRequest() throws Exception {
    for (String invalid : List.of(
        "{\"client_id\":\"bad-claims\",\"claims\":{\"sub\":\"someone-else\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"scope\":\"admin\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"cnf\":{}}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"roles\":[\"admin\"]}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"groups\":[\"admins\"]}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"entitlements\":[\"all\"]}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"scp\":\"admin\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"email\":\"admin@example.com\",\"email_verified\":true}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"preferred_username\":\"admin\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"\":\"empty\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":[\"country\"]}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"long\":\"" + "x".repeat(Clients.maxClaimsLength) + "\"}}",
        // Fewer characters than the limit, but more bytes in UTF-8
        "{\"client_id\":\"bad-claims\",\"claims\":{\"long\":\"" + "\u6f22".repeat(Clients.maxClaimsLength / 2) + "\"}}",
        "{\"client_id\":\"bad-claims\",\"claims\":{\"authorization_details\":[{\"type\":\"payment_initiation\"}]}}"
    ))
      assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), invalid).statusCode()).as(invalid).isEqualTo(400);
  }

  @Test
  public void whenUserSignsInWithOpenIdConnectClientThenItGetsIdTokenAndUserInfo() throws Exception {
    var clientId = new ClientID("webapp");
    var secret = new Secret(registerWebApp(clientId.getValue()));
    upstream.signInAs(new UpstreamStub.User("upstream-ada", "ada@example.com", "Ada Lovelace"));
    // The client is configured with the issuer only, and finds the endpoints by discovery
    var provider = OIDCProviderMetadata.resolve(new Issuer(issuer));
    var state = new State();
    var nonce = new Nonce();
    var verifier = new CodeVerifier();
    var authenticationRequest = new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid", "email", "profile"), clientId, appRedirectUri)
        .endpointURI(provider.getAuthorizationEndpointURI())
        .state(state)
        .nonce(nonce)
        .codeChallenge(verifier, CodeChallengeMethod.S256)
        .build();

    URI redirect = browse(authenticationRequest.toURI()).location();

    var authorizationResponse = AuthorizationResponse.parse(redirect);
    assertThat(authorizationResponse.indicatesSuccess()).as(redirect.toString()).isTrue();
    assertThat(authorizationResponse.getState()).isEqualTo(state);
    var code = authorizationResponse.toSuccessResponse().getAuthorizationCode();
    var tokenRequest = new TokenRequest.Builder(provider.getTokenEndpointURI(), new ClientSecretBasic(clientId, secret), new AuthorizationCodeGrant(code, appRedirectUri, verifier)).build();
    var tokenResponse = OIDCTokenResponseParser.parse(tokenRequest.toHTTPRequest().send());
    assertThat(tokenResponse.indicatesSuccess()).as(() -> tokenResponse.toErrorResponse().getErrorObject().toString()).isTrue();
    var tokens = ((OIDCTokenResponse) tokenResponse.toSuccessResponse()).getOIDCTokens();
    var idTokenValidator = new IDTokenValidator(provider.getIssuer(), clientId, JWSAlgorithm.RS256, provider.getJWKSetURI().toURL());
    var claims = idTokenValidator.validate(tokens.getIDToken(), nonce);
    var userInfoResponse = UserInfoResponse.parse(new UserInfoRequest(provider.getUserInfoEndpointURI(), tokens.getBearerAccessToken()).toHTTPRequest().send());
    userCredentials.addAll(List.of(code.getValue(), tokens.getIDTokenString(), tokens.getAccessToken().getValue()));

    assertThat(claims.getSubject().getValue()).isEqualTo("upstream-ada");
    assertThat(claims.getAudience()).containsExactly(new Audience(clientId));
    assertThat(claims.getAuthenticationTime()).isNotNull();
    assertThat(claims.getStringClaim("email")).isEqualTo("ada@example.com");
    assertThat(claims.getStringClaim("name")).isEqualTo("Ada Lovelace");
    assertThat(userInfoResponse.indicatesSuccess()).isTrue();
    var userInfo = userInfoResponse.toSuccessResponse().getUserInfo();
    assertThat(userInfo.getSubject().getValue()).isEqualTo("upstream-ada");
    assertThat(userInfo.getEmailAddress()).isEqualTo("ada@example.com");
    assertThat(userInfo.getEmailVerified()).isTrue();
    assertThat(userInfo.getName()).isEqualTo("Ada Lovelace");
    assertThat(SignedJWT.parse(tokens.getAccessToken().getValue()).getJWTClaimsSet().getStringClaim("scope")).isEqualTo("openid email profile");
  }

  /// Some upstream providers, such as Apple, send `email_verified` as a string. It is `true` only as `"true"`, and any
  /// other value is `false` rather than failing the sign-in.
  @Test
  public void whenUpstreamSendsEmailVerifiedAsStringThenUserSignsIn() throws Exception {
    String secret = registerWebApp("string-verified");
    Map<Object, Boolean> expected = new LinkedHashMap<>();
    expected.put("true", true);
    expected.put("false", false);
    expected.put("yes", false);
    expected.put(1, false);
    try {
      for (var entry : expected.entrySet()) {
        upstream.signInAs(new UpstreamStub.User("upstream-apple", "ada@example.com", "Ada Lovelace", entry.getKey()));

        JsonNode tokens = json(redeem("string-verified", secret, signIn("string-verified", "openid email", null), null));

        JWTClaimsSet idToken = SignedJWT.parse(tokens.get("id_token").asString()).getJWTClaimsSet();
        assertThat(idToken.getBooleanClaim("email_verified")).as(entry.getKey().toString()).isEqualTo(entry.getValue());
        assertThat(idToken.getStringClaim("email")).isEqualTo("ada@example.com");
        JsonNode userInfo = json(userInfo(tokens.get("access_token").asString()));
        assertThat(userInfo.get("email_verified").isBoolean()).isTrue();
        assertThat(userInfo.get("email_verified").asBoolean()).as(entry.getKey().toString()).isEqualTo(entry.getValue());
      }
    } finally {
      upstream.signInAs(new UpstreamStub.User("upstream-user-1", "ada@example.com", "Ada Lovelace"));
    }
  }

  @Test
  public void whenOnlyOpenidIsRequestedThenUserHasOnlySubject() throws Exception {
    String secret = registerWebApp("subject-only");

    JsonNode tokens = json(redeem("subject-only", secret, signIn("subject-only", "openid", null), null));

    JWTClaimsSet idToken = SignedJWT.parse(tokens.get("id_token").asString()).getJWTClaimsSet();
    assertThat(idToken.getClaims()).doesNotContainKeys("email", "email_verified", "name");
    JsonNode userInfo = json(userInfo(tokens.get("access_token").asString()));
    assertThat(userInfo.propertyNames()).containsExactly("sub");
  }

  /// A token request the upstream provider answers neither with tokens nor with a refusal, e.g. with 202, fails the
  /// sign-in, which the client is told by a redirect with the error, rather than leaving the user waiting
  @Test
  public void whenUpstreamAnswersTheTokenRequestUnexpectedlyThenTheSignInFails() throws Exception {
    registerWebApp("unexpected");
    upstream.tokenStatus = 202;
    try {
      assertRedirectedWithError(authorizeUri("unexpected", appRedirectUri.toString(), "openid email", "s9", null), "server_error", "s9");
    } finally {
      upstream.tokenStatus = null;
    }
  }

  /// The code of the upstream provider is redeemed once by a sign-in. A callback sent again, with the same code and the
  /// same cookie, is refused without redeeming it again, as the authorization no longer waits for the user, and gets no
  /// second code.
  @Test
  public void whenCallbackIsSentAgainThenItIsRefused() throws Exception {
    registerWebApp("replayed");
    int before = upstream.tokenRequests.get();
    signIn("replayed", "openid email", null);
    assertThat(upstream.tokenRequests.get()).isEqualTo(before + 1);
    HttpResponse<String> again = send(lastCallback);
    assertThat(again.statusCode()).as(again.body()).isEqualTo(400);
    assertThat(again.headers().firstValue("Location")).isEmpty();
    assertThat(upstream.tokenRequests.get()).isEqualTo(before + 1);
  }

  @Test
  public void whenCodeIsRedeemedTwiceThenInvalidGrant() throws Exception {
    String secret = registerWebApp("twice");
    String code = signIn("twice", "openid email", null);

    assertThat(redeem("twice", secret, code, null).statusCode()).isEqualTo(200);
    assertInvalidGrant(redeem("twice", secret, code, null));
  }

  @Test
  public void whenCodeVerifierIsWrongOrMissingThenInvalidGrantAndCodeIsUsedUp() throws Exception {
    String secret = registerWebApp("pkce");
    String verifier = Secrets.generate();

    String code = signIn("pkce", "openid", verifier);
    assertInvalidGrant(redeem("pkce", secret, code, Secrets.generate()));
    assertInvalidGrant(redeem("pkce", secret, code, verifier));

    String another = signIn("pkce", "openid", verifier);
    assertInvalidGrant(redeem("pkce", secret, another, null));
  }

  @Test
  public void whenCodeIsRedeemedByAnotherClientOrRedirectUriThenInvalidGrant() throws Exception {
    String secret = registerWebApp("owner");
    String otherSecret = registerWebApp("thief");

    assertInvalidGrant(redeem("thief", otherSecret, signIn("owner", "openid", null), null));
    var response = post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", basic("owner", secret)),
        "grant_type=authorization_code&code=" + signIn("owner", "openid", null) + "&redirect_uri=" + URLEncoder.encode("https://app.example.com/other", UTF_8)
    );
    assertInvalidGrant(response);
  }

  @Test
  public void whenCodeIsRedeemedWithWrongSecretThenInvalidClientAndCodeIsKept() throws Exception {
    String secret = registerWebApp("careful");
    String code = signIn("careful", "openid", null);

    assertInvalidClient(redeem("careful", "wrong-secret", code, null));
    assertThat(redeem("careful", secret, code, null).statusCode()).isEqualTo(200);
  }

  @Test
  public void whenClientOrRedirectUriIsInvalidThenErrorPageWithoutRedirect() throws Exception {
    registerWebApp("strict");

    for (URI request : List.of(
        authorizeUri("unknown-client", appRedirectUri.toString(), "openid", "s", null),
        authorizeUri("strict", "https://evil.example.com/callback", "openid", "s", null),
        authorizeUri("strict", null, "openid", "s", null),
        URI.create(issuer + "/authorize?response_type=code&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8))
    )) {
      Landing landing = browse(request);
      assertThat(landing.location()).as(request.toString()).isNull();
      assertThat(landing.page().statusCode()).as(request.toString()).isEqualTo(400);
      assertThat(landing.page().body()).startsWith("Sign-in failed");
    }
  }

  @Test
  public void whenRequestIsInvalidThenClientIsRedirectedWithError() throws Exception {
    registerWebApp("redirected");
    register("no-sign-in", "a");

    assertRedirectedWithError(authorizeUri("redirected", appRedirectUri.toString(), "email", "s1", null), "invalid_scope", "s1");
    assertRedirectedWithError(URI.create(authorizeUri("redirected", appRedirectUri.toString(), "openid", "s2", null) + "&code_challenge=abc&code_challenge_method=plain"), "invalid_request", "s2");
    assertRedirectedWithError(URI.create(authorizeUri("redirected", appRedirectUri.toString(), "openid", "s3", null) + "&prompt=none"), "login_required", "s3");
    assertRedirectedWithError(URI.create(authorizeUri("redirected", appRedirectUri.toString(), "openid", "s4", null).toString().replace("response_type=code", "response_type=token")), "unsupported_response_type", "s4");
  }

  @Test
  public void whenClientMayNotUseAGrantThenUnauthorizedClient() throws Exception {
    String webAppSecret = registerWebApp("web-only");
    HttpResponse<String> registered = post(
        "/clients",
        Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken),
        "{\"client_id\":\"service-and-app\",\"grant_types\":[\"client_credentials\"],\"redirect_uris\":[]}"
    );
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);

    var response = token("web-only", webAppSecret, "grant_type=client_credentials");
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("unauthorized_client");
    // A client of the client credentials grant can't sign users in, which it is told at its redirect URI only if it
    // has one, which it doesn't
    Landing landing = browse(authorizeUri("service-and-app", appRedirectUri.toString(), "openid", "s", null));
    assertThat(landing.page().statusCode()).isEqualTo(400);
  }

  @Test
  public void whenUserCancelsAtUpstreamThenClientIsRedirectedWithAccessDenied() throws Exception {
    registerWebApp("cancelled");
    upstream.failWith("access_denied");

    assertRedirectedWithError(authorizeUri("cancelled", appRedirectUri.toString(), "openid", "s", null), "access_denied", "s");
  }

  @Test
  public void whenCallbackHasNeitherCodeNorErrorThenClientIsRedirectedWithServerError() throws Exception {
    registerWebApp("codeless");
    var first = send(HttpRequest.newBuilder(authorizeUri("codeless", appRedirectUri.toString(), "openid", "s", null)).GET().build());
    assertThat(first.statusCode()).isEqualTo(302);
    String cookie = first.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
    var atUpstream = send(HttpRequest.newBuilder(URI.create(first.headers().firstValue("Location").orElseThrow())).GET().build());
    var callback = URI.create(atUpstream.headers().firstValue("Location").orElseThrow());
    String state = Form.parse(callback.getRawQuery()).get("state");

    var response = send(HttpRequest.newBuilder(URI.create(callback.toString().substring(0, callback.toString().indexOf('?')) + "?state=" + state))
        .header("Cookie", cookie).GET().build());

    assertThat(response.statusCode()).as(response.body()).isEqualTo(302);
    assertThat(response.headers().firstValue("Location").orElseThrow()).contains("error=server_error");
  }

  @Test
  public void whenCallbackHasNoCookieThenErrorPage() throws Exception {
    registerWebApp("cookieless");
    // The upstream provider redirects to the callback, which is called by another browser, without the cookie
    var first = send(HttpRequest.newBuilder(authorizeUri("cookieless", appRedirectUri.toString(), "openid", "s", null)).GET().build());
    assertThat(first.statusCode()).isEqualTo(302);
    var atUpstream = send(HttpRequest.newBuilder(URI.create(first.headers().firstValue("Location").orElseThrow())).GET().build());
    var callback = URI.create(atUpstream.headers().firstValue("Location").orElseThrow());

    var response = send(HttpRequest.newBuilder(callback).GET().build());

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).contains("another browser");
  }

  /// The only provider, of `UPSTREAM_ISSUER`, has no id and ignores `idp_hint`, as before there could be several
  @Test
  public void whenTheOnlyUpstreamIsHintedThenTheHintIsIgnored() throws Exception {
    registerWebApp("hinted");
    URI request = URI.create(authorizeUri("hinted", appRedirectUri.toString(), "openid", "s", null) + "&idp_hint=google");

    var response = send(HttpRequest.newBuilder(request).GET().build());

    assertThat(response.statusCode()).isEqualTo(302);
    assertThat(response.headers().firstValue("Location")).hasValueSatisfying(l -> assertThat(l).startsWith(upstream.issuer()));
    assertThat(response.headers().firstValue("Set-Cookie")).hasValueSatisfying(c -> assertThat(c).matches(Endpoints.cookiePrefix + "[0-9a-f-]{36}=.*").contains("Path=/callback;"));
  }

  /// The only provider has its callback at `/callback`, as before there could be several
  @Test
  public void whenTheOnlyUpstreamIsConfiguredThenThereAreNoCallbacksOfSeveral() throws Exception {
    assertThat(get("/callback/google?state=" + UUID.randomUUID()).statusCode()).isEqualTo(404);
  }

  @Test
  public void whenUserInfoIsRequestedWithTokenOfNoUserThenRefused() throws Exception {
    assertThat(userInfo(adminToken).statusCode()).isEqualTo(403);
    String secret = register("openid-service", "openid");
    String serviceToken = json(token("openid-service", secret, "grant_type=client_credentials")).get("access_token").asString();
    var response = userInfo(serviceToken);
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).contains("invalid_token"));
    assertThat(send(HttpRequest.newBuilder(uri("/userinfo")).GET().build()).statusCode()).isEqualTo(401);
  }

  @Test
  public void whenWebAppIsRegisteredThenItsGrantAndRedirectUrisAreValidated() throws Exception {
    HttpResponse<String> registered = post(
        "/clients",
        Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken),
        "{\"client_id\":\"described\",\"grant_types\":[\"authorization_code\"],\"redirect_uris\":[\"https://app.example.com/callback\"]}"
    );
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    JsonNode body = json(registered);
    assertThat(body.get("grant_types").toString()).isEqualTo("[\"authorization_code\"]");
    assertThat(body.get("response_types").toString()).isEqualTo("[\"code\"]");
    assertThat(body.get("redirect_uris").toString()).isEqualTo("[\"https://app.example.com/callback\"]");

    for (String invalid : List.of(
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[\"authorization_code\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[\"password\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[],\"redirect_uris\":[]}",
        "{\"client_id\":\"invalid-grant\",\"redirect_uris\":[\"https://app.example.com/callback\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[\"authorization_code\"],\"redirect_uris\":[\"http://app.example.com/callback\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[\"authorization_code\"],\"redirect_uris\":[\"https://app.example.com/callback#fragment\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":[\"authorization_code\"],\"redirect_uris\":[\"/callback\"]}",
        "{\"client_id\":\"invalid-grant\",\"grant_types\":\"authorization_code\",\"redirect_uris\":[\"https://app.example.com/callback\"]}"
    ))
      assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), invalid).statusCode()).as(invalid).isEqualTo(400);
    assertThat(post(
        "/clients",
        Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken),
        "{\"client_id\":\"local-app\",\"grant_types\":[\"authorization_code\"],\"redirect_uris\":[\"http://localhost:3000/callback\"]}"
    ).statusCode()).isEqualTo(201);
  }

  @Test
  public void whenOpenIdConfigurationRequestedThenItDescribesTheProvider() throws Exception {
    JsonNode metadata = json(get("/.well-known/openid-configuration"));
    assertThat(metadata.get("issuer").asString()).isEqualTo(issuer.toString());
    assertThat(metadata.get("authorization_endpoint").asString()).isEqualTo(issuer + "/authorize");
    assertThat(metadata.get("userinfo_endpoint").asString()).isEqualTo(issuer + "/userinfo");
    assertThat(metadata.get("response_types_supported").toString()).isEqualTo("[\"code\"]");
    assertThat(metadata.get("code_challenge_methods_supported").toString()).isEqualTo("[\"S256\"]");
    assertThat(json(get("/.well-known/oauth-authorization-server"))).isEqualTo(metadata);
  }

  @Test
  public void whenHealthRequestedThenOk() throws Exception {
    assertThat(get("/health").statusCode()).isEqualTo(200);
  }

  // Resource indicators, RFC 8707, and token exchange, RFC 8693

  private static final String exchangeType = "urn:ietf:params:oauth:grant-type:token-exchange";
  private static final String accessTokenType = "urn:ietf:params:oauth:token-type:access_token";

  @Test
  public void whenClientRegisteredWithResourceThenTokensForTheResourceHaveItAsAudience() throws Exception {
    HttpResponse<String> registered = register(Map.of("client_id", "orders-v1", "resource", "https://orders.example.com/v1"));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    assertThat(json(registered).get("resource").asString()).isEqualTo("https://orders.example.com/v1");
    String secret = register("orders-caller", "orders:read");

    JsonNode response = json(token("orders-caller", secret, "grant_type=client_credentials&resource=" + encode("https://orders.example.com/v1")));

    assertThat(claims(response).getAudience()).containsExactly("https://orders.example.com/v1");
    assertThat(claims(json(token("orders-caller", secret, "grant_type=client_credentials"))).getAudience()).isEmpty();
  }

  /// A client with a default resource gets tokens for it when it names none, as most clients of OAuth don't, and still
  /// a token for the identity provider itself for the registration scope
  @Test
  public void whenClientHasADefaultResourceThenItsTokensForNoResourceAreForIt() throws Exception {
    String clientId = "defaulted-" + UUID.randomUUID();
    var registration = new LinkedHashMap<String, Object>();
    registration.put("client_id", clientId);
    registration.put("scope", "a " + Clients.RegistrationScope);
    registration.put("default_resource", "HTTPS://orders.example.com/api/");
    HttpResponse<String> registered = register(registration);
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    assertThat(json(registered).get("default_resource").asString()).isEqualTo("https://orders.example.com/api");
    String secret = json(registered).get("client_secret").asString();
    ordersApi();

    JsonNode defaulted = json(token(clientId, secret, "grant_type=client_credentials"));
    JsonNode named = json(token(clientId, secret, "grant_type=client_credentials&resource=" + encode("https://never-registered.example.com")));
    JsonNode forRegistering = json(token(clientId, secret, "grant_type=client_credentials&scope=" + Clients.RegistrationScope));

    assertThat(claims(defaulted).getAudience()).containsExactly("https://orders.example.com/api");
    assertThat(defaulted.get("scope").asString()).isEqualTo("a");
    // A resource it names is not the default resource, and here not that of a client
    assertThat(named.get("error").asString()).isEqualTo("invalid_target");
    assertThat(named.get("error_description").asString()).isEqualTo("The resource is unknown");
    assertThat(claims(forRegistering).getAudience()).isEmpty();
    assertThat(forRegistering.get("scope").asString()).isEqualTo(Clients.RegistrationScope);
    // A registrar of the registration scope alone asks for it without scope too
    String registrar = "defaulted-registrar-" + UUID.randomUUID();
    HttpResponse<String> registeredRegistrar = register(Map.of("client_id", registrar, "scope", Clients.RegistrationScope, "default_resource", "https://orders.example.com/api"));
    JsonNode registrarToken = json(token(registrar, json(registeredRegistrar).get("client_secret").asString(), "grant_type=client_credentials"));
    assertThat(claims(registrarToken).getAudience()).isEmpty();
    assertThat(registrarToken.get("scope").asString()).isEqualTo(Clients.RegistrationScope);
    // With other scopes, the token is for the default resource, which can't have the registration scope
    HttpResponse<String> mixed = token(clientId, secret, "grant_type=client_credentials&scope=" + encode("a " + Clients.RegistrationScope));
    assertThat(mixed.statusCode()).isEqualTo(400);
    assertThat(json(mixed).get("error").asString()).isEqualTo("invalid_scope");
  }

  @Test
  public void whenDefaultResourceIsUnknownThenInvalidTarget() throws Exception {
    String clientId = "unknown-default-" + UUID.randomUUID();
    HttpResponse<String> registered = register(Map.of("client_id", clientId, "scope", "a", "default_resource", "https://unregistered-default.example.com"));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String secret = json(registered).get("client_secret").asString();

    HttpResponse<String> response = token(clientId, secret, "grant_type=client_credentials");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_target");
    assertThat(json(response).get("error_description").asString()).isEqualTo("The default resource of the client is unknown");
    var webApp = new LinkedHashMap<String, Object>(Map.of("client_id", clientId + "-web", "grant_types", List.of("authorization_code"), "redirect_uris", List.of(appRedirectUri.toString()), "default_resource", "https://unregistered-default.example.com"));
    assertThat(register(webApp).statusCode()).isEqualTo(201);
    assertRedirectedWithError(authorizeUri(clientId + "-web", appRedirectUri.toString(), "openid", "a-state", null), "invalid_target", "a-state");
    assertThat(register(Map.of("client_id", clientId + "-invalid", "default_resource", "no-uri")).statusCode()).isEqualTo(400);
  }

  @Test
  public void whenResourceIsUnknownOrInvalidThenInvalidTarget() throws Exception {
    String secret = register("unknown-resource-caller", "a");
    for (String resource : List.of("https://unknown.example.com", "https://orders.example.com/#fragment", "orders-api", "relative/path", "x:/")) {
      HttpResponse<String> response = token("unknown-resource-caller", secret, "grant_type=client_credentials&resource=" + encode(resource));
      assertThat(response.statusCode()).as(resource).isEqualTo(400);
      assertThat(json(response).get("error").asString()).as(resource).isEqualTo("invalid_target");
    }
    HttpResponse<String> several = token("unknown-resource-caller", secret, "grant_type=client_credentials&resource=https%3A%2F%2Fa.example.com&resource=https%3A%2F%2Fb.example.com");
    assertThat(several.statusCode()).isEqualTo(400);
    assertThat(json(several).get("error").asString()).isEqualTo("invalid_request");
  }

  @Test
  public void whenAudienceIsGivenOutsideATokenExchangeThenInvalidRequest() throws Exception {
    String secret = register("audience-caller", "a");
    HttpResponse<String> response = token("audience-caller", secret, "grant_type=client_credentials&audience=" + encode("https://orders.example.com"));
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_request");
    HttpResponse<String> code = token("audience-caller", secret, "grant_type=authorization_code&code=a-code&redirect_uri=" + encode("https://app.example.com/cb") + "&audience=orders-api");
    assertThat(code.statusCode()).isEqualTo(400);
    assertThat(json(code).get("error").asString()).isEqualTo("invalid_request");
  }

  @Test
  public void whenResourceIsTakenThenConflictAndTheClientIdIsNotTaken() throws Exception {
    assertThat(register(Map.of("client_id", "first-of-resource", "resource", "https://taken.example.com")).statusCode()).isEqualTo(201);

    HttpResponse<String> second = register(Map.of("client_id", "second-of-resource", "resource", "https://taken.example.com"));

    assertThat(second.statusCode()).as(second.body()).isEqualTo(409);
    assertThat(json(second).get("error_description").asString()).isEqualTo("Resource https://taken.example.com is taken");
    assertThat(register(Map.of("client_id", "second-of-resource")).statusCode()).isEqualTo(201);
  }

  /// Registrations of the same resource at the same time: one gets the resource, and the others are refused, without
  /// taking their client ids, also when one finds the resource taken only as it stores its changes
  /// (the-backend-project/identity-provider#27)
  @Test
  public void whenResourceIsRegisteredByOthersAtTheSameTimeThenTheClientIdsOfTheRefusedAreNotTaken() throws Exception {
    for (int round = 0; round < 5; round++) {
      String resource = "https://raced-" + round + ".example.com";
      List<String> clientIds = List.of("raced-a-" + round, "raced-b-" + round, "raced-c-" + round);
      var registrations = clientIds.stream()
          .map(clientId -> CompletableFuture.supplyAsync(() -> {
            try {
              return register(Map.of("client_id", clientId, "resource", resource));
            } catch (IOException | InterruptedException e) {
              throw new IllegalStateException(e);
            }
          }))
          .toList();
      List<Integer> statuses = registrations.stream().map(CompletableFuture::join).map(HttpResponse::statusCode).toList();

      assertThat(statuses).as(resource).containsOnlyOnce(201).containsOnly(201, 409);
      for (int i = 0; i < clientIds.size(); i++) {
        if (statuses.get(i) == 409)
          assertThat(register(Map.of("client_id", clientIds.get(i))).statusCode()).as(clientIds.get(i)).isEqualTo(201);
      }
    }
  }

  @Test
  public void whenResourceOrTargetsAreInvalidThenBadRequest() throws Exception {
    for (Map<String, Object> invalid : List.<Map<String, Object>>of(
        Map.of("client_id", "invalid-resource", "resource", "not a uri"),
        Map.of("client_id", "invalid-resource", "resource", "relative"),
        Map.of("client_id", "invalid-resource", "resource", "https://example.com/#fragment"),
        // Its normalized form, x:, is no URI
        Map.of("client_id", "invalid-resource", "resource", "x:/"),
        Map.of("client_id", "invalid-resource", "default_resource", "https:/"),
        Map.of("client_id", "invalid-resource", "resource", 42),
        Map.of("client_id", "invalid-resource", "grant_types", List.of(exchangeType)),
        Map.of("client_id", "invalid-resource", "token_exchange_targets", List.of("orders-api")),
        Map.of("client_id", "invalid-resource", "grant_types", List.of(exchangeType), "token_exchange_targets", List.of("not a target")),
        Map.of("client_id", "invalid-resource", "grant_types", List.of(exchangeType), "token_exchange_targets", "orders-api")
    ))
      assertThat(register(invalid).statusCode()).as(invalid.toString()).isEqualTo(400);
  }

  @Test
  public void whenResourceIsRegisteredThenItIsNormalized() throws Exception {
    HttpResponse<String> registered = register(Map.of("client_id", "normalized-api", "resource", "HTTPS://Normalized.Example.com:443/mcp/"));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    assertThat(json(registered).get("resource").asString()).isEqualTo("https://normalized.example.com/mcp");
    String secret = register("normalized-caller", "a");

    JsonNode response = json(token("normalized-caller", secret, "grant_type=client_credentials&resource=" + encode("https://NORMALIZED.example.com/mcp/")));

    assertThat(claims(response).getAudience()).containsExactly("https://normalized.example.com/mcp");
    assertThat(register(Map.of("client_id", "normalized-again", "resource", "https://normalized.example.com/mcp")).statusCode()).isEqualTo(409);
  }

  @Test
  public void whenImportedClientsHaveResourcesThenATakenResourceFailsTheImportAndAClientImportedBeforeIsKept() {
    var mcp = ImportedClients.parse("[{\"client_id\": \"imported-mcp\", \"secret_hash\": \"" + legacyHash + "\", \"resource\": \"https://imported-mcp.example.com\"}]", "test");
    IdentityProvider.importClients(stateMachine, inbox, mcp);
    assertThatNoException().isThrownBy(() -> IdentityProvider.importClients(stateMachine, inbox, mcp));

    var other = ImportedClients.parse("[{\"client_id\": \"imported-other\", \"secret_hash\": \"" + legacyHash + "\", \"resource\": \"https://imported-mcp.example.com\"}]", "test");

    assertThatThrownBy(() -> IdentityProvider.importClients(stateMachine, inbox, other)).hasMessageContaining("Resource https://imported-mcp.example.com is taken");
  }

  @Test
  public void whenAClientImportedBeforeHasAnotherResourceThenTheImportWarnsOfItAndJudgesDefaultResourcesByTheRegistered() throws Exception {
    IdentityProvider.importClients(stateMachine, inbox, ImportedClients.parse("""
        [{"client_id": "imported-plain", "secret_hash": "%s"},
         {"client_id": "imported-kept", "secret_hash": "%s", "resource": "https://imported-kept.example.com"},
         {"client_id": "imported-changed", "secret_hash": "%s", "scope": "a b", "default_resource": "https://imported-kept.example.com"}]
        """.formatted(legacyHash, legacyHash, legacyHash), "test"));
    // imported-plain has got a resource, and imported-kept has lost its own, in the configuration
    var now = ImportedClients.parse("""
        [{"client_id": "imported-plain", "secret_hash": "%s", "resource": "https://imported-plain.example.com"},
         {"client_id": "imported-kept", "secret_hash": "%s"},
         {"client_id": "imported-defaulted", "secret_hash": "%s", "default_resource": "https://imported-plain.example.com"},
         {"client_id": "imported-defaulted-kept", "secret_hash": "%s", "default_resource": "https://imported-kept.example.com"},
         {"client_id": "imported-changed", "secret_hash": "%s", "scope": "b a", "default_resource": "https://imported-unknown.example.com", "grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"], "token_exchange_targets": ["https://imported-kept.example.com"]}]
        """.formatted(legacyHash, legacyHash, legacyHash, legacyHash, legacyHash), "test");
    var out = new ByteArrayOutputStream();
    var stdout = System.out;
    System.setOut(new PrintStream(out, true, UTF_8));
    try {
      IdentityProvider.importClients(stateMachine, inbox, now);
    } finally {
      System.setOut(stdout);
    }
    assertThat(out.toString(UTF_8))
        .contains("imported client imported-plain is already registered with other resources than configured, and is kept as is: resource none, not https://imported-plain.example.com as configured")
        .contains("imported client imported-kept is already registered with other resources than configured, and is kept as is: resource https://imported-kept.example.com, not none as configured")
        // Only the resources are compared, as the refusal gives no more of the client
        .contains("imported client imported-changed is already registered with other resources than configured, and is kept as is: "
            + "default_resource https://imported-kept.example.com, not https://imported-unknown.example.com as configured")
        .doesNotContain("grant_types")
        .contains("the default_resource https://imported-plain.example.com of imported client imported-defaulted")
        // The resource imported-kept is registered with is a client's
        .doesNotContain("of imported client imported-defaulted-kept")
        // Judged by the default resource imported-changed is registered with, not the one configured
        .doesNotContain("of imported client imported-changed");
    // A registration answers with the resource of the client of the client id
    HttpResponse<String> response = register(Map.of("client_id", "imported-kept", "resource", "https://imported-other.example.com"));
    assertThat(response.statusCode()).isEqualTo(409);
    assertThat(json(response).get("error_description").asString()).isEqualTo(Clients.clientIdTaken("imported-kept", "https://imported-kept.example.com"));
    assertThat(json(register(Map.of("client_id", "imported-plain"))).get("error_description").asString()).isEqualTo(Clients.clientIdTaken("imported-plain", null));
    // and says it for programs in members of its own
    assertThat(json(response).get("taken").asString()).isEqualTo("client_id");
    assertThat(json(response).get("registered_client").get("client_id").asString()).isEqualTo("imported-kept");
    assertThat(json(response).get("registered_client").get("resource").asString()).isEqualTo("https://imported-kept.example.com");
    assertThat(json(response).get("registered_client").propertyNames()).containsExactly("client_id", "resource");
    assertThat(json(register(Map.of("client_id", "imported-plain"))).get("registered_client").has("resource")).isFalse();
  }

  @Test
  public void whenTheResourcesOfTwoImportedClientsAreSwappedThenBothAreKeptWithAWarning() throws Exception {
    IdentityProvider.importClients(stateMachine, inbox, ImportedClients.parse("""
        [{"client_id": "swapped-a", "secret_hash": "%s", "resource": "https://swapped-a.example.com"},
         {"client_id": "swapped-b", "secret_hash": "%s", "resource": "https://swapped-b.example.com"}]
        """.formatted(legacyHash, legacyHash), "test"));
    var swapped = ImportedClients.parse("""
        [{"client_id": "swapped-a", "secret_hash": "%s", "resource": "https://swapped-b.example.com"},
         {"client_id": "swapped-b", "secret_hash": "%s", "resource": "https://swapped-a.example.com"}]
        """.formatted(legacyHash, legacyHash), "test");
    var out = new ByteArrayOutputStream();
    var stdout = System.out;
    System.setOut(new PrintStream(out, true, UTF_8));
    try {
      IdentityProvider.importClients(stateMachine, inbox, swapped);
    } finally {
      System.setOut(stdout);
    }
    assertThat(out.toString(UTF_8))
        .contains("imported client swapped-a is already registered with other resources than configured, and is kept as is: resource https://swapped-a.example.com, not https://swapped-b.example.com as configured")
        .contains("imported client swapped-b is already registered with other resources than configured, and is kept as is: resource https://swapped-b.example.com, not https://swapped-a.example.com as configured");
    // A taken client id comes before a taken resource, while a free client id with a taken resource is refused for it
    assertThat(json(register(Map.of("client_id", "swapped-a", "resource", "https://swapped-b.example.com"))).get("error_description").asString())
        .isEqualTo(Clients.clientIdTaken("swapped-a", "https://swapped-a.example.com"));
    var resourceTaken = json(register(Map.of("client_id", "swapped-c", "resource", "https://swapped-b.example.com")));
    assertThat(resourceTaken.get("error_description").asString()).isEqualTo("Resource https://swapped-b.example.com is taken");
    assertThat(resourceTaken.get("taken").asString()).isEqualTo("resource");
    assertThat(resourceTaken.has("registered_client")).isFalse();
    assertThat(register(Map.of("client_id", "swapped-c")).statusCode()).isEqualTo(201);
  }

  @Test
  public void whenUserSignsInForResourceThenTheAccessTokenIsForIt() throws Exception {
    assertThat(register(Map.of("client_id", "signin-api", "resource", "https://signin-api.example.com")).statusCode()).isEqualTo(201);
    String secret = registerWebApp("resource-webapp");
    String verifier = "v".repeat(43);

    String code = signIn(authorizeUri("resource-webapp", appRedirectUri.toString(), "openid", "a-state", verifier), "https://signin-api.example.com");
    HttpResponse<String> response = token("resource-webapp", secret, redeemForm(code, verifier) + "&resource=" + encode("https://signin-api.example.com"));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(claims(json(response)).getAudience()).containsExactly("https://signin-api.example.com");
    // The ID token is for the client, whatever the resource
    assertThat(SignedJWT.parse(json(response).get("id_token").asString()).getJWTClaimsSet().getAudience()).containsExactly("resource-webapp");
    // Without a resource in the token request, the token is for that of the authorization request
    String another = signIn(authorizeUri("resource-webapp", appRedirectUri.toString(), "openid", "a-state", verifier), "https://signin-api.example.com");
    assertThat(claims(json(token("resource-webapp", secret, redeemForm(another, verifier)))).getAudience()).containsExactly("https://signin-api.example.com");
    // A token for a resource is for that service alone, and not for the UserInfo endpoint
    assertThat(userInfo(json(response).get("access_token").asString()).statusCode()).isEqualTo(401);
  }

  @Test
  public void whenWebAppHasADefaultResourceThenTheUsersAccessTokenIsForIt() throws Exception {
    assertThat(register(Map.of("client_id", "signin-default-api", "resource", "https://signin-default-api.example.com")).statusCode()).isEqualTo(201);
    var webApp = Map.of("client_id", "default-webapp", "grant_types", List.of("authorization_code"), "redirect_uris", List.of(appRedirectUri.toString()), "default_resource", "https://signin-default-api.example.com");
    HttpResponse<String> registered = register(webApp);
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String secret = json(registered).get("client_secret").asString();
    String verifier = "v".repeat(43);

    String code = signIn(authorizeUri("default-webapp", appRedirectUri.toString(), "openid", "a-state", verifier), null);
    HttpResponse<String> response = token("default-webapp", secret, redeemForm(code, verifier));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(claims(json(response)).getAudience()).containsExactly("https://signin-default-api.example.com");
    // The token request may name it too, as it is the resource of the authorization request
    String another = signIn(authorizeUri("default-webapp", appRedirectUri.toString(), "openid", "a-state", verifier), null);
    assertThat(token("default-webapp", secret, redeemForm(another, verifier) + "&resource=" + encode("https://signin-default-api.example.com")).statusCode()).isEqualTo(200);
  }

  @Test
  public void whenResourceOfCodeRedemptionDiffersThenInvalidTarget() throws Exception {
    assertThat(register(Map.of("client_id", "differing-api", "resource", "https://differing-api.example.com")).statusCode()).isEqualTo(201);
    String secret = registerWebApp("differing-webapp");
    String verifier = "v".repeat(43);
    String code = signIn(authorizeUri("differing-webapp", appRedirectUri.toString(), "openid", "a-state", verifier), null);

    HttpResponse<String> response = token("differing-webapp", secret, redeemForm(code, verifier) + "&resource=" + encode("https://differing-api.example.com"));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_target");
  }

  @Test
  public void whenAuthorizationIsForUnknownOrInvalidResourceThenClientIsRedirectedWithInvalidTarget() throws Exception {
    registerWebApp("unknown-resource-webapp");
    for (String resource : List.of("https://unknown.example.com", "no-uri"))
      assertRedirectedWithError(
          URI.create(authorizeUri("unknown-resource-webapp", appRedirectUri.toString(), "openid", "a-state", null) + "&resource=" + encode(resource)),
          "invalid_target",
          "a-state"
      );
    // audience is for the token exchange only
    assertRedirectedWithError(
        URI.create(authorizeUri("unknown-resource-webapp", appRedirectUri.toString(), "openid", "a-state", null) + "&audience=" + encode("https://orders.example.com")),
        "invalid_request",
        "a-state"
    );
  }

  /// An MCP server, a client with the resource that MCP clients get the user's tokens for, exchanges a user's token
  /// for a token for the application behind it
  @Test
  public void whenServiceExchangesUsersTokenThenItGetsTokenForTargetOnBehalfOfTheUser() throws Exception {
    assertThat(register(Map.of("client_id", "mcp-app", "resource", "https://mcp-app.example.com")).statusCode()).isEqualTo(201);
    String mcpSecret = registerExchanger("mcp-server", "https://mcp.example.com/mcp", List.of("mcp-app"));
    String webSecret = registerWebApp("mcp-client");
    String verifier = "v".repeat(43);
    String code = signIn(authorizeUri("mcp-client", appRedirectUri.toString(), "openid email", "a-state", verifier), "https://mcp.example.com/mcp");
    JsonNode userTokens = json(token("mcp-client", webSecret, redeemForm(code, verifier)));
    String subjectToken = userTokens.get("access_token").asString();
    userCredentials.add(subjectToken);

    HttpResponse<String> response = exchange("mcp-server", mcpSecret, subjectToken, "audience=mcp-app");

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JsonNode body = json(response);
    assertThat(body.get("issued_token_type").asString()).isEqualTo(accessTokenType);
    assertThat(body.get("token_type").asString()).isEqualTo("Bearer");
    assertThat(body.get("scope").asString()).isEqualTo("openid email");
    JWTClaimsSet subject = claims(userTokens);
    JWTClaimsSet exchanged = claims(body);
    assertThat(exchanged.getSubject()).isEqualTo(subject.getSubject());
    assertThat(exchanged.getAudience()).containsExactly("https://mcp-app.example.com");
    assertThat(exchanged.getStringClaim("client_id")).isEqualTo("mcp-server");
    assertThat(exchanged.getJSONObjectClaim("act")).isEqualTo(Map.of("sub", "mcp-server"));
    assertThat(exchanged.getExpirationTime()).isBeforeOrEqualTo(subject.getExpirationTime());
    // The target named by its resource
    assertThat(claims(json(exchange("mcp-server", mcpSecret, subjectToken, "resource=" + encode("https://mcp-app.example.com")))).getAudience())
        .containsExactly("https://mcp-app.example.com");
    // Some of the scopes of the subject token
    assertThat(json(exchange("mcp-server", mcpSecret, subjectToken, "audience=mcp-app&scope=openid")).get("scope").asString()).isEqualTo("openid");
    assertThat(eventLog()).doesNotContain(subjectToken).doesNotContain(body.get("access_token").asString());
  }

  @Test
  public void whenExchangedTokenIsExchangedAgainThenItsActorIsNested() throws Exception {
    assertThat(register(Map.of("client_id", "ledger", "scope", "a")).statusCode()).isEqualTo(201);
    String hopSecret = registerExchanger("hop", null, List.of("ledger"));
    String frontSecret = registerExchanger("front", "https://front.example.com", List.of("hop"));

    JsonNode first = json(exchange("front", frontSecret, subjectToken("https://front.example.com", "a"), "audience=hop"));
    assertThat(claims(first).getAudience()).containsExactly("hop");
    HttpResponse<String> second = exchange("hop", hopSecret, first.get("access_token").asString(), "audience=ledger");

    assertThat(second.statusCode()).as(second.body()).isEqualTo(200);
    JWTClaimsSet claims = claims(json(second));
    assertThat(claims.getAudience()).containsExactly("ledger");
    assertThat(claims.getStringClaim("client_id")).isEqualTo("hop");
    assertThat(claims.getJSONObjectClaim("act")).isEqualTo(Map.of("sub", "hop", "act", Map.of("sub", "front")));
  }

  /// A subject token which is invalid or has expired is told apart from the refusals of policy, as a new token may
  /// be exchanged, e.g. by an MCP server which asks its client for one
  @Test
  public void whenSubjectTokenIsInvalidOrExpiredThenInvalidGrant() throws Exception {
    assertThat(register(Map.of("client_id", "guarded-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("guarded-mcp", "https://guarded-mcp.example.com", List.of("guarded-app"));
    long now = Instant.now().getEpochSecond();
    String forged = new Keys(Keys.generate(), issuer, Clock.systemUTC()).sign(new Tokens.IssuedToken(
        UUID.randomUUID().toString(), adminId, adminId, "a", now, now + 300, null, null, "https://guarded-mcp.example.com", null
    ));
    String expired = signingKeys.sign(new Tokens.IssuedToken(
        UUID.randomUUID().toString(), adminId, adminId, "a", now - 600, now - 300, null, null, "https://guarded-mcp.example.com", null
    ));
    for (String subjectToken : List.of("not-a-token", forged, expired)) {
      HttpResponse<String> response = exchange("guarded-mcp", secret, subjectToken, "audience=guarded-app");
      assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
      assertThat(json(response).get("error").asString()).isEqualTo("invalid_grant");
      // The description doesn't say why, which the event log does
      assertThat(json(response).get("error_description").asString()).isEqualTo("The subject token is invalid");
    }
    assertThat(eventLog())
        .contains("The subject token has expired")
        .contains("The subject token is not a valid access token of the identity provider");
  }

  /// A subject token not issued for the client is refused as a request the policy refuses, which a new token of the
  /// same kind wouldn't change
  @Test
  public void whenSubjectTokenIsNotForTheClientThenInvalidRequest() throws Exception {
    assertThat(register(Map.of("client_id", "picky-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("picky-mcp", "https://picky-mcp.example.com", List.of("picky-app"));
    for (String subjectToken : List.of(
        subjectToken(ordersApi(), "a"),
        json(token(adminId, adminSecret, "grant_type=client_credentials")).get("access_token").asString()
    )) {
      HttpResponse<String> response = exchange("picky-mcp", secret, subjectToken, "audience=picky-app");
      assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
      assertThat(json(response).get("error").asString()).isEqualTo("invalid_request");
      assertThat(json(response).get("error_description").asString()).isEqualTo("The subject token was not issued for the client");
    }
  }

  /// The API behind an MCP server needn't be registered: the MCP server's registration names it by its resource, which
  /// the token exchanged is for
  @Test
  public void whenTargetIsAResourceOfNoClientThenTheTokenIsForIt() throws Exception {
    HttpResponse<String> registered = register(Map.of("client_id", "fronting-mcp", "scope", "a", "resource", "https://fronting-mcp.example.com", "grant_types", List.of(exchangeType), "token_exchange_targets", List.of("HTTPS://Unregistered-API.example.com/")));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    assertThat(json(registered).get("token_exchange_targets").get(0).asString()).isEqualTo("https://unregistered-api.example.com");
    String secret = json(registered).get("client_secret").asString();
    String subjectToken = subjectToken("https://fronting-mcp.example.com", "a");

    HttpResponse<String> response = exchange("fronting-mcp", secret, subjectToken, "audience=" + encode("https://unregistered-api.example.com:443"));
    HttpResponse<String> other = exchange("fronting-mcp", secret, subjectToken, "resource=" + encode("https://another-unregistered-api.example.com"));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(claims(json(response)).getAudience()).containsExactly("https://unregistered-api.example.com");
    assertThat(other.statusCode()).isEqualTo(400);
    assertThat(json(other).get("error").asString()).isEqualTo("invalid_target");
    assertThat(json(other).get("error_description").asString()).isEqualTo("The client may not exchange tokens for the target");
  }

  @Test
  public void whenTargetIsUnknownOrNotOfTheClientThenInvalidTarget() throws Exception {
    assertThat(register(Map.of("client_id", "allowed-app", "scope", "a")).statusCode()).isEqualTo(201);
    assertThat(register(Map.of("client_id", "other-app", "resource", "https://other-app.example.com")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("limited-mcp", "https://limited-mcp.example.com", List.of("allowed-app", "unregistered-app"));
    String subjectToken = subjectToken("https://limited-mcp.example.com", "a");
    for (String target : List.of("audience=unregistered-app", "audience=other-app", "resource=" + encode("https://other-app.example.com"), "audience=not%20a%20target", "audience=allowed-app&resource=" + encode("https://other-app.example.com"))) {
      HttpResponse<String> response = exchange("limited-mcp", secret, subjectToken, target);
      assertThat(response.statusCode()).as(target).isEqualTo(400);
      assertThat(json(response).get("error").asString()).as(target).isEqualTo("invalid_target");
    }
    // An audience too long to be a resource is told of the limit
    HttpResponse<String> tooLong = exchange("limited-mcp", secret, subjectToken, "audience=" + encode("https://limited.example.com/" + "a".repeat(Clients.maxResourceLength)));
    assertThat(json(tooLong).get("error_description").asString()).contains("of at most " + Clients.maxResourceLength + " characters");
    assertThat(exchange("limited-mcp", secret, subjectToken, "audience=allowed-app").statusCode()).isEqualTo(200);
  }

  @Test
  public void whenScopeExceedsSubjectTokenThenInvalidScope() throws Exception {
    assertThat(register(Map.of("client_id", "scoped-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("scoped-mcp", "https://scoped-mcp.example.com", List.of("scoped-app"));

    HttpResponse<String> response = exchange("scoped-mcp", secret, subjectToken("https://scoped-mcp.example.com", "a"), "audience=scoped-app&scope=a%20b");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_scope");
  }

  /// A token for registering clients is for the identity provider alone: a service a token for it is sent to could
  /// register clients with it
  @Test
  public void whenTokenIsForAResourceThenItHasNoRegistrationScope() throws Exception {
    String clientId = "registrar-" + UUID.randomUUID();
    String secret = register(clientId, "a " + Clients.RegistrationScope);

    HttpResponse<String> all = token(clientId, secret, "grant_type=client_credentials&resource=" + encode(ordersApi()));
    HttpResponse<String> registration = token(clientId, secret, "grant_type=client_credentials&resource=" + encode(ordersApi()) + "&scope=" + Clients.RegistrationScope);

    assertThat(all.statusCode()).as(all.body()).isEqualTo(200);
    assertThat(json(all).get("scope").asString()).isEqualTo("a");
    // A token for a resource is refused at registration whatever its scopes
    assertThat(registration(UUID.randomUUID().toString(), "a", null, json(all).get("access_token").asString()).statusCode()).isEqualTo(401);
    assertThat(registration.statusCode()).isEqualTo(400);
    assertThat(json(registration).get("error").asString()).isEqualTo("invalid_scope");
    // For no resource it has
    assertThat(json(token(clientId, secret, "grant_type=client_credentials")).get("scope").asString()).isEqualTo("a " + Clients.RegistrationScope);
  }

  /// A subject token with the registration scope, as one for a resource issued before it had none, is exchanged
  /// without it, and one of that scope alone not at all
  @Test
  public void whenSubjectTokenHasTheRegistrationScopeThenItIsNotExchanged() throws Exception {
    assertThat(register(Map.of("client_id", "registrar-target", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("registrar-mcp", "https://registrar-mcp.example.com", List.of("registrar-target"));
    String subjectToken = signed("a " + Clients.RegistrationScope, "https://registrar-mcp.example.com", null);
    String registrationOnly = signed(Clients.RegistrationScope, "https://registrar-mcp.example.com", null);

    HttpResponse<String> all = exchange("registrar-mcp", secret, subjectToken, "audience=registrar-target");
    HttpResponse<String> registration = exchange("registrar-mcp", secret, subjectToken, "audience=registrar-target&scope=" + Clients.RegistrationScope);
    HttpResponse<String> none = exchange("registrar-mcp", secret, registrationOnly, "audience=registrar-target");

    assertThat(all.statusCode()).as(all.body()).isEqualTo(200);
    assertThat(json(all).get("scope").asString()).isEqualTo("a");
    // A token for a resource is refused at registration whatever its scopes
    assertThat(registration(UUID.randomUUID().toString(), "a", null, json(all).get("access_token").asString()).statusCode()).isEqualTo(401);
    for (HttpResponse<String> refused : List.of(registration, none)) {
      assertThat(refused.statusCode()).as(refused.body()).isEqualTo(400);
      assertThat(json(refused).get("error").asString()).isEqualTo("invalid_scope");
    }
  }

  @Test
  public void whenSubjectTokenHasTheMostActorsThenItIsNotExchanged() throws Exception {
    assertThat(register(Map.of("client_id", "chained-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("chained-mcp", "https://chained-mcp.example.com", List.of("chained-app"));
    Map<String, Object> act = null;
    for (int i = 1; i < Tokens.maxActors; i++)
      act = act == null ? Map.of("sub", "actor-" + i) : Map.of("sub", "actor-" + i, "act", act);

    HttpResponse<String> last = exchange("chained-mcp", secret, signed("a", "https://chained-mcp.example.com", act), "audience=chained-app");
    HttpResponse<String> tooMany = exchange("chained-mcp", secret, signed("a", "https://chained-mcp.example.com", Map.of("sub", "actor-0", "act", act)), "audience=chained-app");

    assertThat(last.statusCode()).as(last.body()).isEqualTo(200);
    assertThat(tooMany.statusCode()).as(tooMany.body()).isEqualTo(400);
    assertThat(json(tooMany).get("error").asString()).isEqualTo("invalid_request");
    assertThat(json(tooMany).get("error_description").asString()).isEqualTo("The subject token was exchanged too many times");
  }

  /// An access token of a client signed with the keys of the identity provider, as one it issued, for the resource
  private static String signed(String scope, String resource, Map<String, Object> act) {
    long now = Instant.now().getEpochSecond();
    String clientId = "subject-" + UUID.randomUUID();
    return signingKeys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), clientId, clientId, scope, now, now + 300, null, null, resource, act));
  }

  @Test
  public void whenClientMayNotExchangeTokensThenUnauthorizedClient() throws Exception {
    String secret = register("non-exchanger", "a");

    HttpResponse<String> response = exchange("non-exchanger", secret, subjectToken(ordersApi(), "a"), "audience=orders-api");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("unauthorized_client");
  }

  @Test
  public void whenTokenExchangeIsInvalidThenInvalidRequest() throws Exception {
    String secret = registerExchanger("malformed-mcp", "https://malformed-mcp.example.com", List.of("orders-api"));
    String subjectToken = subjectToken("https://malformed-mcp.example.com", "a");
    for (String form : List.of(
        "grant_type=" + encode(exchangeType) + "&subject_token_type=" + encode(accessTokenType) + "&audience=orders-api",
        "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&audience=orders-api",
        "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token&audience=orders-api",
        "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&subject_token_type=" + encode(accessTokenType),
        "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&subject_token_type=" + encode(accessTokenType) + "&audience=orders-api&actor_token=" + subjectToken + "&actor_token_type=" + encode(accessTokenType),
        "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&subject_token_type=" + encode(accessTokenType) + "&audience=orders-api&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Arefresh_token"
    )) {
      HttpResponse<String> response = token("malformed-mcp", secret, form);
      assertThat(response.statusCode()).as(form).isEqualTo(400);
      assertThat(json(response).get("error").asString()).as(form).isEqualTo("invalid_request");
    }
    assertThat(eventLog()).doesNotContain(subjectToken);
  }

  @Test
  public void whenTokenIsExchangedWithDPoPProofThenItIsBoundToItsKey() throws Exception {
    assertThat(register(Map.of("client_id", "bound-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("bound-mcp", "https://bound-mcp.example.com", List.of("bound-app"));
    String form = exchangeForm(subjectToken("https://bound-mcp.example.com", "a"), "audience=bound-app");

    HttpResponse<String> response = dpopToken("bound-mcp", secret, form, tokenProof(dpopKey));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(json(response).get("token_type").asString()).isEqualTo("DPoP");
    assertThat(jkt(json(response))).isEqualTo(dpopKey.computeThumbprint().toString());
  }

  @Test
  public void whenTokenBoundByDPoPIsExchangedThenAProofIsRequiredAndTheTokenIsBoundToItsKey() throws Exception {
    assertThat(register(Map.of("client_id", "sender-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("sender-mcp", "https://sender-mcp.example.com", List.of("sender-app"));
    String subject = "subject-" + UUID.randomUUID();
    HttpResponse<String> bound = dpopToken(subject, register(subject, "a"), "grant_type=client_credentials&resource=" + encode("https://sender-mcp.example.com"), tokenProof(ecKey()));
    assertThat(bound.statusCode()).as(bound.body()).isEqualTo(200);
    String form = exchangeForm(json(bound).get("access_token").asString(), "audience=sender-app");

    HttpResponse<String> withoutProof = token("sender-mcp", secret, form);
    HttpResponse<String> withProof = dpopToken("sender-mcp", secret, form, tokenProof(dpopKey));

    assertThat(withoutProof.statusCode()).as(withoutProof.body()).isEqualTo(400);
    assertThat(json(withoutProof).get("error").asString()).isEqualTo("invalid_dpop_proof");
    assertThat(withProof.statusCode()).as(withProof.body()).isEqualTo(200);
    assertThat(jkt(json(withProof))).isEqualTo(dpopKey.computeThumbprint().toString());
  }

  @Test
  public void whenUserInfoIsRequestedWithExchangedTokenThenRefused() throws Exception {
    assertThat(register(Map.of("client_id", "userinfo-app", "scope", "a")).statusCode()).isEqualTo(201);
    String secret = registerExchanger("userinfo-mcp", "https://userinfo-mcp.example.com", List.of("userinfo-app"));
    String exchanged = json(exchange("userinfo-mcp", secret, subjectToken("https://userinfo-mcp.example.com", "openid"), "audience=userinfo-app")).get("access_token").asString();

    assertThat(userInfo(exchanged).statusCode()).isEqualTo(401);
  }

  @Test
  public void whenMetadataRequestedThenItHasTheTokenExchangeGrant() throws Exception {
    assertThat(json(get("/.well-known/openid-configuration")).get("grant_types_supported").toString()).contains(exchangeType);
  }

  /// The resource of a client which no exchanger in the tests may exchange tokens for, registered once
  private static String ordersApi() throws IOException, InterruptedException {
    HttpResponse<String> response = register(Map.of("client_id", "orders-api", "resource", "https://orders.example.com/api"));
    assertThat(response.statusCode()).as(response.body()).isIn(201, 409);
    return "https://orders.example.com/api";
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, UTF_8);
  }

  private static HttpResponse<String> register(Map<String, Object> registration) throws IOException, InterruptedException {
    return post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(registration));
  }

  /// Registers a client of the token exchange grant, with the scope a and openid, and returns its secret
  ///
  /// @param resource the resource of the client, or null for none
  private static String registerExchanger(String clientId, String resource, List<String> targets) throws IOException, InterruptedException {
    var registration = new LinkedHashMap<String, Object>();
    registration.put("client_id", clientId);
    registration.put("scope", "a openid");
    if (resource != null)
      registration.put("resource", resource);
    registration.put("grant_types", List.of(Clients.ClientCredentials, exchangeType));
    registration.put("token_exchange_targets", targets);
    HttpResponse<String> response = register(registration);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(json(response).get("token_exchange_targets").toString()).isEqualTo(DataType.objectMapper.writeValueAsString(targets));
    return json(response).get("client_secret").asString();
  }

  /// An access token of a client of the scopes for the resource, the subject token of a token exchange
  private static String subjectToken(String resource, String scope) throws IOException, InterruptedException {
    String clientId = "subject-" + UUID.randomUUID();
    String secret = register(clientId, scope);
    HttpResponse<String> response = token(clientId, secret, "grant_type=client_credentials&resource=" + encode(resource));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return json(response).get("access_token").asString();
  }

  private static String exchangeForm(String subjectToken, String target) {
    return "grant_type=" + encode(exchangeType) + "&subject_token=" + subjectToken + "&subject_token_type=" + encode(accessTokenType) + "&" + target;
  }

  private static HttpResponse<String> exchange(String clientId, String secret, String subjectToken, String target) throws IOException, InterruptedException {
    return token(clientId, secret, exchangeForm(subjectToken, target));
  }

  /// Signs the user in by the authorization request, with the resource, if any, and returns the code the client gets
  private static String signIn(URI authorizeUri, String resource) throws IOException, InterruptedException {
    URI uri = resource != null ? URI.create(authorizeUri + "&resource=" + encode(resource)) : authorizeUri;
    Landing landing = browse(uri);
    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsKey("code");
    userCredentials.add(parameters.get("code"));
    return parameters.get("code");
  }

  private static String redeemForm(String code, String verifier) {
    return "grant_type=authorization_code&code=" + code + "&redirect_uri=" + encode(appRedirectUri.toString()) + "&code_verifier=" + verifier;
  }

  // Access tokens bound by DPoP, RFC 9449

  /// The key of the client the DPoP proofs are made with
  private static final ECKey dpopKey = ecKey();

  @Test
  public void whenTokenRequestedWithDPoPProofThenTokenIsBoundToItsKey() throws Exception {
    String secret = register("dpop-client", "a");

    HttpResponse<String> response = dpopToken("dpop-client", secret, "grant_type=client_credentials", tokenProof(dpopKey));

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(json(response).get("token_type").asString()).isEqualTo("DPoP");
    assertThat(jkt(json(response))).isEqualTo(dpopKey.computeThumbprint().toString());
    // Without a proof the client gets a bearer token
    JsonNode bearer = json(token("dpop-client", secret, "grant_type=client_credentials"));
    assertThat(bearer.get("token_type").asString()).isEqualTo("Bearer");
    assertThat(claims(bearer).getClaim("cnf")).isNull();
  }

  @Test
  public void whenClientOfPrivateKeyJwtRequestsTokenWithDPoPProofThenTokenIsBoundToTheKeyOfTheProof() throws Exception {
    RSAKey key = rsaKey();
    registerPrivateKeyJwt("dpop-asserting", "a", key, Map.of());
    var request = HttpRequest.newBuilder(uri("/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", tokenProof(dpopKey))
        .POST(BodyPublishers.ofString("grant_type=client_credentials&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8)
            + "&client_assertion=" + assertion("dpop-asserting", key, JWSAlgorithm.RS256, issuer.toString(), 60)))
        .build();

    HttpResponse<String> response = send(request);

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(json(response).get("token_type").asString()).isEqualTo("DPoP");
    assertThat(jkt(json(response))).isEqualTo(dpopKey.computeThumbprint().toString());
  }

  /// A web app redeems the code with a DPoP proof made by the OpenID Connect SDK of Nimbus, and calls UserInfo with the
  /// token bound to its key
  @Test
  public void whenCodeRedeemedWithDPoPProofThenAccessTokenIsBoundAndUserInfoTakesItWithAProof() throws Exception {
    var clientId = new ClientID("dpop-webapp");
    var secret = new Secret(registerWebApp(clientId.getValue()));
    upstream.signInAs(new UpstreamStub.User("upstream-grace", "grace@example.com", "Grace Hopper"));
    var provider = OIDCProviderMetadata.resolve(new Issuer(issuer));
    var proofs = new DefaultDPoPProofFactory(dpopKey, JWSAlgorithm.ES256);
    var verifier = new CodeVerifier();
    String code = signIn(clientId.getValue(), "openid email", verifier.getValue());
    var tokenRequest = new TokenRequest.Builder(
        provider.getTokenEndpointURI(),
        new ClientSecretBasic(clientId, secret),
        new AuthorizationCodeGrant(new com.nimbusds.oauth2.sdk.AuthorizationCode(code), appRedirectUri, verifier)
    ).build().toHTTPRequest();
    tokenRequest.setDPoP(proofs.createDPoPJWT("POST", provider.getTokenEndpointURI()));

    var tokenResponse = OIDCTokenResponseParser.parse(tokenRequest.send());

    assertThat(tokenResponse.indicatesSuccess()).as(() -> tokenResponse.toErrorResponse().getErrorObject().toString()).isTrue();
    var tokens = ((OIDCTokenResponse) tokenResponse.toSuccessResponse()).getOIDCTokens();
    assertThat(tokens.getDPoPAccessToken()).isNotNull();
    String accessToken = tokens.getAccessToken().getValue();
    userCredentials.addAll(List.of(tokens.getIDTokenString(), accessToken));
    assertThat(SignedJWT.parse(accessToken).getJWTClaimsSet().getJSONObjectClaim("cnf")).containsEntry("jkt", dpopKey.computeThumbprint().toString());
    var userInfoRequest = new UserInfoRequest(provider.getUserInfoEndpointURI(), tokens.getDPoPAccessToken()).toHTTPRequest();
    userInfoRequest.setDPoP(proofs.createDPoPJWT("GET", provider.getUserInfoEndpointURI(), tokens.getDPoPAccessToken()));
    var userInfoResponse = UserInfoResponse.parse(userInfoRequest.send());
    assertThat(userInfoResponse.indicatesSuccess()).as(() -> userInfoResponse.toErrorResponse().getErrorObject().toString()).isTrue();
    assertThat(userInfoResponse.toSuccessResponse().getUserInfo().getSubject().getValue()).isEqualTo("upstream-grace");
    // The proof of a UserInfo request is claimed by the inbox, so it can't be used again
    var replayed = send(HttpRequest.newBuilder(uri("/userinfo"))
        .header("Authorization", "DPoP " + accessToken)
        .header("DPoP", userInfoRequest.getDPoP().serialize())
        .GET()
        .build());
    assertThat(replayed.statusCode()).isEqualTo(401);
    assertThat(replayed.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v)
        .startsWith("DPoP realm=\"" + issuer + "\", algs=\"RS256 PS256 ES256\"")
        .contains("error=\"invalid_dpop_proof\""));
    // Bound to the key, the token is refused as a bearer token
    var asBearer = userInfo(accessToken);
    assertThat(asBearer.statusCode()).isEqualTo(401);
    assertThat(asBearer.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v)
        .contains("error=\"invalid_token\"")
        .endsWith(", DPoP realm=\"" + issuer + "\", algs=\"RS256 PS256 ES256\""));
  }

  /// A code redemption with a proof used before is refused before the code is redeemed, so the code can be redeemed
  /// with a new proof
  @Test
  public void whenCodeRedemptionHasAProofUsedBeforeThenTheCodeIsNotUsedUp() throws Exception {
    var clientId = new ClientID("dpop-replaying-webapp");
    var secret = new Secret(registerWebApp(clientId.getValue()));
    upstream.signInAs(new UpstreamStub.User("upstream-ada", "ada@example.com", "Ada Lovelace"));
    var provider = OIDCProviderMetadata.resolve(new Issuer(issuer));
    var proofs = new DefaultDPoPProofFactory(dpopKey, JWSAlgorithm.ES256);
    var proof = proofs.createDPoPJWT("POST", provider.getTokenEndpointURI());
    var first = redeemWithProof(provider, clientId, secret, signIn(clientId.getValue(), "openid", null), proof);
    assertThat(first.indicatesSuccess()).as(() -> first.toErrorResponse().getErrorObject().toString()).isTrue();
    userCredentials.add(first.toSuccessResponse().getTokens().getAccessToken().getValue());
    String code = signIn(clientId.getValue(), "openid", null);

    var replayed = redeemWithProof(provider, clientId, secret, code, proof);

    assertThat(replayed.indicatesSuccess()).isFalse();
    assertThat(replayed.toErrorResponse().getErrorObject().getCode()).isEqualTo("invalid_dpop_proof");
    var retried = redeemWithProof(provider, clientId, secret, code, proofs.createDPoPJWT("POST", provider.getTokenEndpointURI()));
    assertThat(retried.indicatesSuccess()).as(() -> retried.toErrorResponse().getErrorObject().toString()).isTrue();
    userCredentials.add(retried.toSuccessResponse().getTokens().getAccessToken().getValue());
  }

  private TokenResponse redeemWithProof(OIDCProviderMetadata provider, ClientID clientId, Secret secret, String code, SignedJWT proof) throws Exception {
    var request = new TokenRequest.Builder(
        provider.getTokenEndpointURI(),
        new ClientSecretBasic(clientId, secret),
        new AuthorizationCodeGrant(new com.nimbusds.oauth2.sdk.AuthorizationCode(code), appRedirectUri)
    ).build().toHTTPRequest();
    request.setDPoP(proof);
    return OIDCTokenResponseParser.parse(request.send());
  }

  /// The token of a client is refused at the UserInfo endpoint, with the challenge of the scheme of the token: DPoP for
  /// a token bound to a key, and Bearer for one which isn't
  @Test
  public void whenTokenOfAClientIsSentToUserInfoThenItIsRefusedWithTheChallengeOfItsScheme() throws Exception {
    String secret = register("dpop-service", "openid");
    String bound = json(dpopToken("dpop-service", secret, "grant_type=client_credentials", tokenProof(dpopKey))).get("access_token").asString();
    String bearer = json(token("dpop-service", secret, "grant_type=client_credentials")).get("access_token").asString();

    var response = send(HttpRequest.newBuilder(uri("/userinfo"))
        .header("Authorization", "DPoP " + bound)
        .header("DPoP", new DefaultDPoPProofFactory(dpopKey, JWSAlgorithm.ES256)
            .createDPoPJWT("GET", uri("/userinfo"), new com.nimbusds.oauth2.sdk.token.DPoPAccessToken(bound)).serialize())
        .GET()
        .build());

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValue(
        "DPoP realm=\"" + issuer + "\", algs=\"RS256 PS256 ES256\", error=\"invalid_token\", error_description=\"The access token is not one of a user\""
    );
    var asBearer = userInfo(bearer);
    assertThat(asBearer.statusCode()).isEqualTo(401);
    assertThat(asBearer.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v)
        .startsWith("Bearer")
        .contains("error_description=\"The access token is not one of a user\""));
  }

  /// A bearer token sent with DPoP is refused, as it isn't bound to the key of the proof
  @Test
  public void whenBearerTokenIsSentWithDPoPThenRefused() throws Exception {
    String secret = registerWebApp("bearer-webapp");
    upstream.signInAs(new UpstreamStub.User("upstream-alan", "alan@example.com", "Alan Turing"));
    String code = signIn("bearer-webapp", "openid", null);
    String accessToken = json(redeem("bearer-webapp", secret, code, null)).get("access_token").asString();
    userCredentials.add(accessToken);
    assertThat(userInfo(accessToken).statusCode()).isEqualTo(200);

    var response = send(HttpRequest.newBuilder(uri("/userinfo"))
        .header("Authorization", "DPoP " + accessToken)
        .header("DPoP", new DefaultDPoPProofFactory(dpopKey, JWSAlgorithm.ES256)
            .createDPoPJWT("GET", uri("/userinfo"), new com.nimbusds.oauth2.sdk.token.DPoPAccessToken(accessToken)).serialize())
        .GET()
        .build());

    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).startsWith("DPoP").contains("error=\"invalid_token\""));
  }

  /// A token bound by DPoP can register clients too, with a proof, and is refused as a bearer token there
  @Test
  public void whenRegistrarHasDPoPTokenThenItRegistersWithAProof() throws Exception {
    String bound = json(dpopToken(adminId, adminSecret, "grant_type=client_credentials", tokenProof(dpopKey))).get("access_token").asString();
    String body = "{\"client_id\":\"registered-with-dpop\",\"scope\":\"a\"}";

    var asBearer = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + bound), body);
    assertThat(asBearer.statusCode()).isEqualTo(401);
    String proof = new DefaultDPoPProofFactory(dpopKey, JWSAlgorithm.ES256)
        .createDPoPJWT("POST", uri("/clients"), new com.nimbusds.oauth2.sdk.token.DPoPAccessToken(bound)).serialize();
    var withProof = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "DPoP " + bound, "DPoP", proof), body);
    assertThat(withProof.statusCode()).as(withProof.body()).isEqualTo(201);
  }

  /// Each kind of invalid proof is refused with invalid_dpop_proof of RFC 9449 section 5, which tells the client nothing
  /// else, while the event log tells what is wrong
  @Test
  public void whenDPoPProofIsInvalidThenTokenRequestIsRefused() throws Exception {
    String secret = register("invalid-proofs", "a");
    String tokenEndpoint = issuer + "/token";
    Map<String, String> proofs = new LinkedHashMap<>();
    proofs.put("The typ of the DPoP proof is not dpop+jwt", dpopProof(dpopKey, h -> h.type(JOSEObjectType.JWT), proofClaims("POST", tokenEndpoint)));
    proofs.put("The DPoP proof has no jwk", dpopProof(dpopKey, h -> new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dpop+jwt")), proofClaims("POST", tokenEndpoint)));
    proofs.put("The DPoP proof is not signed by its jwk", dpopProof(dpopKey, h -> h.jwk(ecKey().toPublicJWK()), proofClaims("POST", tokenEndpoint)));
    proofs.put("The htm of the DPoP proof is not the method of the request", dpopProof(dpopKey, h -> h, proofClaims("GET", tokenEndpoint)));
    proofs.put("The htu of the DPoP proof is not the URL of the request", dpopProof(dpopKey, h -> h, proofClaims("POST", issuer + "/userinfo")));
    proofs.put("The DPoP proof was issued more than 60 seconds ago", dpopProof(dpopKey, h -> h, proofClaims("POST", tokenEndpoint).issueTime(Date.from(Instant.now().minusSeconds(600)))));
    proofs.put("The DPoP proof has no iat", dpopProof(dpopKey, h -> h, proofClaims("POST", tokenEndpoint).issueTime(null)));
    proofs.put("The jti of the DPoP proof is missing", dpopProof(dpopKey, h -> h, proofClaims("POST", tokenEndpoint).jwtID(null)));
    proofs.put("The DPoP proof is not a signed JWT", "not-a-proof");
    for (var proof : proofs.entrySet()) {
      HttpResponse<String> response = dpopToken("invalid-proofs", secret, "grant_type=client_credentials", proof.getValue());
      assertDPoPProofRefused(response, "The DPoP proof is invalid");
      assertThat(response.body()).doesNotContain(proof.getKey());
    }
    var several = send(HttpRequest.newBuilder(uri("/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", basic("invalid-proofs", secret))
        .header("DPoP", tokenProof(dpopKey))
        .header("DPoP", tokenProof(dpopKey))
        .POST(BodyPublishers.ofString("grant_type=client_credentials"))
        .build());
    assertDPoPProofRefused(several, "The DPoP proof is invalid");
    String eventLog = eventLog();
    for (String reason : proofs.keySet())
      assertThat(eventLog).contains(reason);
    assertThat(eventLog).contains("Several DPoP headers");
  }

  /// The jti of a proof is claimed by its token request, so it can be used once, also on another instance
  @Test
  public void whenDPoPProofIsReplayedThenTokenRequestIsRefused() throws Exception {
    String secret = register("replaying-client", "a");
    String proof = tokenProof(dpopKey);
    assertThat(dpopToken("replaying-client", secret, "grant_type=client_credentials", proof).statusCode()).isEqualTo(200);

    HttpResponse<String> replayed = dpopToken("replaying-client", secret, "grant_type=client_credentials", proof);

    assertDPoPProofRefused(replayed, "The DPoP proof is invalid");
    assertThat(eventLog()).contains("The DPoP proof was used before");
  }

  /// A client registered with dpop_bound_access_tokens, RFC 9449 section 5.2, gets only tokens bound by DPoP
  @Test
  public void whenClientIsRegisteredWithDPoPBoundAccessTokensThenItsRequestsWithoutProofAreRefused() throws Exception {
    String body = "{\"client_id\":\"dpop-bound\",\"scope\":\"a\",\"dpop_bound_access_tokens\":true}";
    HttpResponse<String> registered = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), body);
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    assertThat(json(registered).get("dpop_bound_access_tokens").asBoolean()).isTrue();
    String secret = json(registered).get("client_secret").asString();

    assertDPoPProofRefused(token("dpop-bound", secret, "grant_type=client_credentials"), "The client must send a DPoP proof");
    assertThat(dpopToken("dpop-bound", secret, "grant_type=client_credentials", tokenProof(dpopKey)).statusCode()).isEqualTo(200);
    String notBoolean = "{\"client_id\":\"dpop-bound-2\",\"scope\":\"a\",\"dpop_bound_access_tokens\":\"yes\"}";
    assertThat(post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), notBoolean).statusCode()).isEqualTo(400);
  }

  private static void assertDPoPProofRefused(HttpResponse<String> response, String description) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_dpop_proof");
    assertThat(json(response).get("error_description").asString()).isEqualTo(description);
  }

  private static ECKey ecKey() {
    try {
      return new ECKeyGenerator(Curve.P_256).generate();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  /// A proof for the token endpoint, made with the key by the OpenID Connect SDK of Nimbus
  private static String tokenProof(ECKey key) throws JOSEException {
    return new DefaultDPoPProofFactory(key, JWSAlgorithm.ES256).createDPoPJWT("POST", URI.create(issuer + "/token")).serialize();
  }

  private static JWTClaimsSet.Builder proofClaims(String method, String url) {
    return new JWTClaimsSet.Builder()
        .jwtID(UUID.randomUUID().toString())
        .claim("htm", method)
        .claim("htu", url)
        .issueTime(new Date());
  }

  /// A proof signed with the EC key, with its public key in the header unless the header is changed
  private static String dpopProof(ECKey key, java.util.function.UnaryOperator<JWSHeader.Builder> header, JWTClaimsSet.Builder claims) throws JOSEException {
    var builder = new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK());
    var jwt = new SignedJWT(header.apply(builder).build(), claims.build());
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }

  private static HttpResponse<String> dpopToken(String clientId, String secret, String form, String proof) throws IOException, InterruptedException {
    return post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", basic(clientId, secret), "DPoP", proof), form);
  }

  /// The cnf.jkt of the access token of a token response
  private static String jkt(JsonNode tokenResponse) throws ParseException {
    return (String) claims(tokenResponse).getJSONObjectClaim("cnf").get("jkt");
  }

  @Test
  public void whenUnknownPathOrMethodThenNotFoundOrNotAllowed() throws Exception {
    assertThat(get("/unknown").statusCode()).isEqualTo(404);
    assertThat(get("/token").statusCode()).isEqualTo(405);
  }

  // Refresh tokens

  /// Registers a web app of the refresh token grant, which signs users in at the redirect URI, and returns its secret
  private static String registerRefreshingWebApp(String clientId) throws IOException, InterruptedException {
    HttpResponse<String> response = register(Map.of(
        "client_id", clientId,
        "grant_types", List.of(Clients.AuthorizationCode, Clients.RefreshToken),
        "redirect_uris", List.of(appRedirectUri.toString())
    ));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    assertThat(json(response).get("grant_types").toString()).contains(Clients.RefreshToken);
    return json(response).get("client_secret").asString();
  }

  /// Signs the user in to the web app, redeems the code, and returns the token response
  private static JsonNode signedIn(String clientId, String secret, String scope) throws IOException, InterruptedException {
    String verifier = Secrets.generate();
    HttpResponse<String> response = redeem(clientId, secret, signIn(clientId, scope, verifier), verifier);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JsonNode tokens = json(response);
    if (tokens.has("refresh_token"))
      userCredentials.add(tokens.get("refresh_token").asString());
    return tokens;
  }

  private static String refreshForm(String refreshToken) {
    return "grant_type=refresh_token&refresh_token=" + encode(refreshToken);
  }

  /// Refreshes with the refresh token, and keeps the refresh token of a response, to check that it isn't in the event
  /// log
  private static HttpResponse<String> refresh(String clientId, String secret, String form) throws IOException, InterruptedException {
    return kept(token(clientId, secret, form));
  }

  private static HttpResponse<String> kept(HttpResponse<String> response) {
    if (response.statusCode() == 200 && json(response).has("refresh_token"))
      userCredentials.add(json(response).get("refresh_token").asString());
    return response;
  }

  private static void assertInvalidRefreshToken(HttpResponse<String> response) {
    assertInvalidGrant(response);
    assertThat(json(response).get("error_description").asString()).isEqualTo("The refresh token is invalid or revoked");
  }

  @Test
  public void whenWebAppOfRefreshTokenGrantSignsUserInThenItRefreshesTheTokensWithANewRefreshTokenEachTime() throws Exception {
    String secret = registerRefreshingWebApp("refreshing-app");
    JsonNode signedIn = signedIn("refreshing-app", secret, "openid email profile");
    String first = signedIn.get("refresh_token").asString();
    JWTClaimsSet firstIdToken = SignedJWT.parse(signedIn.get("id_token").asString()).getJWTClaimsSet();
    assertThat(firstIdToken.getStringClaim("nonce")).isEqualTo("n-a-state");

    // As an OpenID Connect client sees it
    HttpResponse<String> response = refresh("refreshing-app", secret, refreshForm(first));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(response.headers().firstValue("Cache-Control")).hasValue("no-store");
    var parsed = OIDCTokenResponseParser.parse(com.nimbusds.oauth2.sdk.util.JSONObjectUtils.parse(response.body()));
    assertThat(parsed.indicatesSuccess()).as(response.body()).isTrue();
    OIDCTokenResponse refreshed = (OIDCTokenResponse) parsed.toSuccessResponse();
    String second = refreshed.getOIDCTokens().getRefreshToken().getValue();
    assertThat(second).isNotEqualTo(first);
    assertThat(refreshed.getOIDCTokens().getAccessToken().getLifetime()).isEqualTo(tokenLifetime.toSeconds());
    assertThat(refreshed.getOIDCTokens().getAccessToken().getScope().toString()).isEqualTo("openid email profile");

    // A new access token, of the same user, which the UserInfo endpoint accepts
    JWTClaimsSet accessToken = claims(json(response));
    assertThat(accessToken.getJWTID()).isNotEqualTo(claims(signedIn).getJWTID());
    assertThat(accessToken.getSubject()).isEqualTo(claims(signedIn).getSubject());
    assertThat(accessToken.getStringClaim("client_id")).isEqualTo("refreshing-app");
    HttpResponse<String> userInfo = userInfo(json(response).get("access_token").asString());
    assertThat(userInfo.statusCode()).isEqualTo(200);
    assertThat(json(userInfo).get("email").asString()).isEqualTo("ada@example.com");

    // And a new ID token of the sign-in, without a nonce, OpenID Connect Core section 12.2
    JWTClaimsSet idToken = refreshed.getOIDCTokens().getIDToken().getJWTClaimsSet();
    assertThat(idToken.getSubject()).isEqualTo(firstIdToken.getSubject());
    assertThat(idToken.getAudience()).containsExactly("refreshing-app");
    assertThat(idToken.getLongClaim("auth_time")).isEqualTo(firstIdToken.getLongClaim("auth_time"));
    assertThat(idToken.getClaim("nonce")).isNull();
    assertThat(idToken.getStringClaim("email")).isEqualTo("ada@example.com");

    // The next refresh token refreshes again
    HttpResponse<String> again = refresh("refreshing-app", secret, refreshForm(second));
    assertThat(again.statusCode()).as(again.body()).isEqualTo(200);
    assertThat(json(again).get("refresh_token").asString()).isNotEqualTo(second).isNotEqualTo(first);

    // Only the hashes of the refresh tokens are stored
    String eventLog = eventLog();
    assertThat(eventLog).contains(Secrets.hash(first), Secrets.hash(second));
    for (String credential : List.of(first, second, json(again).get("refresh_token").asString()))
      assertThat(eventLog).doesNotContain(credential);
  }

  @Test
  public void whenWebAppIsNotOfRefreshTokenGrantThenItGetsNoRefreshTokenAndMayNotRefresh() throws Exception {
    String secret = registerWebApp("non-refreshing-app");
    JsonNode signedIn = signedIn("non-refreshing-app", secret, "openid");
    assertThat(signedIn.has("refresh_token")).isFalse();

    HttpResponse<String> response = refresh("non-refreshing-app", secret, refreshForm("a-refresh-token"));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("unauthorized_client");
  }

  /// A refresh token used again, RFC 9700 section 4.14.2: one of the two holding it is not the client, so the refresh
  /// tokens of the sign-in are revoked, the latest too
  @Test
  public void whenRefreshTokenIsUsedAgainThenTheRefreshTokensOfTheSignInAreRevoked() throws Exception {
    String secret = registerRefreshingWebApp("reused-refresh-app");
    String first = signedIn("reused-refresh-app", secret, "openid").get("refresh_token").asString();
    HttpResponse<String> refreshed = refresh("reused-refresh-app", secret, refreshForm(first));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    String second = json(refreshed).get("refresh_token").asString();

    assertInvalidRefreshToken(refresh("reused-refresh-app", secret, refreshForm(first)));
    assertInvalidRefreshToken(refresh("reused-refresh-app", secret, refreshForm(second)));
    assertThat(eventLog()).contains("The refresh token was used before");

    // Another sign-in has refresh tokens of its own
    String other = signedIn("reused-refresh-app", secret, "openid").get("refresh_token").asString();
    assertThat(refresh("reused-refresh-app", secret, refreshForm(other)).statusCode()).isEqualTo(200);
  }

  /// Two refreshes with the same refresh token at the same time are a refresh token used again, whichever is first:
  /// only one of them gets tokens, and its refresh token is revoked with the others
  @Test
  public void whenRefreshTokenIsUsedTwiceAtTheSameTimeThenOnlyOneRefreshesAndTheFamilyIsRevoked() throws Exception {
    String secret = registerRefreshingWebApp("racing-refresh-app");
    String refreshToken = signedIn("racing-refresh-app", secret, "openid").get("refresh_token").asString();

    List<HttpResponse<String>> responses;
    try (var executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
      var futures = new java.util.ArrayList<java.util.concurrent.Future<HttpResponse<String>>>();
      for (int i = 0; i < 2; i++)
        futures.add(executor.submit(() -> refresh("racing-refresh-app", secret, refreshForm(refreshToken))));
      responses = new java.util.ArrayList<>();
      for (var future : futures)
        responses.add(future.get());
    }

    assertThat(responses).extracting(HttpResponse::statusCode).containsExactlyInAnyOrder(200, 400);
    HttpResponse<String> refreshed = responses.stream().filter(r -> r.statusCode() == 200).findFirst().orElseThrow();
    assertInvalidRefreshToken(refresh("racing-refresh-app", secret, refreshForm(json(refreshed).get("refresh_token").asString())));
  }

  /// A code redeemed again, RFC 6749 section 4.1.2: one of the two redeeming it may have stolen it, so the refresh
  /// tokens issued for it are revoked. A code of another client, or without its code verifier, revokes nothing, so
  /// that a used code alone, e.g. from the browser's history, doesn't sign the user out.
  @Test
  public void whenCodeRedeemedWithRefreshTokenIsRedeemedAgainThenItsRefreshTokensAreRevoked() throws Exception {
    String secret = registerRefreshingWebApp("replayed-code-app");
    String otherSecret = registerRefreshingWebApp("replaying-other-app");
    String verifier = Secrets.generate();
    String code = signIn("replayed-code-app", "openid", verifier);
    HttpResponse<String> redeemed = kept(redeem("replayed-code-app", secret, code, verifier));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);
    String refreshToken = json(redeemed).get("refresh_token").asString();

    assertInvalidGrant(redeem("replaying-other-app", otherSecret, code, verifier));
    assertInvalidGrant(redeem("replayed-code-app", secret, code, Secrets.generate()));
    HttpResponse<String> refreshed = refresh("replayed-code-app", secret, refreshForm(refreshToken));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);

    HttpResponse<String> again = redeem("replayed-code-app", secret, code, verifier);
    assertInvalidGrant(again);
    assertThat(json(again).get("error_description").asString()).isEqualTo("The authorization code is invalid or used");
    assertInvalidRefreshToken(refresh("replayed-code-app", secret, refreshForm(json(refreshed).get("refresh_token").asString())));
    assertThat(eventLog()).contains("The authorization code was redeemed before, with a refresh token");

    // Revoked once: the code redeemed yet again is refused as any used code
    assertInvalidGrant(redeem("replayed-code-app", secret, code, verifier));
  }

  /// A refresh token of another client, or an unknown one, is refused alike, and doesn't use up the refresh token
  @Test
  public void whenRefreshTokenIsOfAnotherClientThenItIsRefusedWithoutUsingItUp() throws Exception {
    String secret = registerRefreshingWebApp("owning-refresh-app");
    String otherSecret = registerRefreshingWebApp("other-refresh-app");
    String refreshToken = signedIn("owning-refresh-app", secret, "openid").get("refresh_token").asString();

    assertInvalidRefreshToken(refresh("other-refresh-app", otherSecret, refreshForm(refreshToken)));
    assertInvalidRefreshToken(refresh("other-refresh-app", otherSecret, refreshForm("an-unknown-refresh-token")));
    assertThat(eventLog()).contains("The refresh token was issued to another client");

    assertThat(refresh("owning-refresh-app", secret, refreshForm(refreshToken)).statusCode()).isEqualTo(200);
  }

  /// The access token of a refresh may have fewer scopes than the refresh token, which keeps all of them, RFC 6749
  /// section 6
  @Test
  public void whenRefreshNarrowsTheScopeThenOnlyTheAccessTokenHasFewerScopes() throws Exception {
    String secret = registerRefreshingWebApp("narrowing-refresh-app");
    String refreshToken = signedIn("narrowing-refresh-app", secret, "openid email profile").get("refresh_token").asString();

    // Not more than the refresh token has, which isn't used up
    HttpResponse<String> exceeding = refresh("narrowing-refresh-app", secret, refreshForm(refreshToken) + "&scope=openid%20offline_access");
    assertThat(exceeding.statusCode()).as(exceeding.body()).isEqualTo(400);
    assertThat(json(exceeding).get("error").asString()).isEqualTo("invalid_scope");
    HttpResponse<String> invalid = refresh("narrowing-refresh-app", secret, refreshForm(refreshToken) + "&scope=");
    assertThat(json(invalid).get("error").asString()).isEqualTo("invalid_scope");

    HttpResponse<String> narrowed = refresh("narrowing-refresh-app", secret, refreshForm(refreshToken) + "&scope=openid");
    assertThat(narrowed.statusCode()).as(narrowed.body()).isEqualTo(200);
    assertThat(json(narrowed).get("scope").asString()).isEqualTo("openid");
    assertThat(SignedJWT.parse(json(narrowed).get("id_token").asString()).getJWTClaimsSet().getClaim("email")).isNull();

    HttpResponse<String> widened = refresh("narrowing-refresh-app", secret, refreshForm(json(narrowed).get("refresh_token").asString()));
    assertThat(json(widened).get("scope").asString()).isEqualTo("openid email profile");
  }

  @Test
  public void whenRefreshIsInvalidThenItIsRefused() throws Exception {
    String secret = registerRefreshingWebApp("invalid-refresh-app");
    String refreshToken = signedIn("invalid-refresh-app", secret, "openid").get("refresh_token").asString();

    HttpResponse<String> missing = refresh("invalid-refresh-app", secret, "grant_type=refresh_token");
    assertThat(missing.statusCode()).isEqualTo(400);
    assertThat(json(missing).get("error").asString()).isEqualTo("invalid_request");
    // The resource is that of the authorization request, which had none
    HttpResponse<String> otherResource = refresh("invalid-refresh-app", secret, refreshForm(refreshToken) + "&resource=" + encode("https://elsewhere.example.com"));
    assertThat(otherResource.statusCode()).isEqualTo(400);
    assertThat(json(otherResource).get("error").asString()).isEqualTo("invalid_target");
    assertInvalidClient(refresh("invalid-refresh-app", "a-wrong-secret", refreshForm(refreshToken)));

    // None of them used it up
    assertThat(refresh("invalid-refresh-app", secret, refreshForm(refreshToken)).statusCode()).isEqualTo(200);
  }

  @Test
  public void whenRefreshTokenGrantIsWithoutAuthorizationCodeGrantThenRegistrationIsRefused() throws Exception {
    HttpResponse<String> response = register(Map.of("client_id", "refresh-only", "grant_types", List.of(Clients.RefreshToken)));
    assertThat(response.statusCode()).isEqualTo(400);
  }

  @Test
  public void refreshTokenGrantIsInTheMetadata() throws Exception {
    assertThat(json(get("/.well-known/openid-configuration")).get("grant_types_supported").toString()).contains("\"" + Clients.RefreshToken + "\"");
  }

  /// A refresh token of a public client issued with a DPoP proof is bound to its key, RFC 9449 section 5, and its next
  /// refresh tokens too
  @Test
  public void whenPublicClientRedeemsWithDPoPThenItsRefreshTokenIsBoundToTheKey() throws Exception {
    HttpResponse<String> registered = register(Map.of(
        "client_id", "dpop-native-app",
        "token_endpoint_auth_method", Clients.None,
        "grant_types", List.of(Clients.AuthorizationCode, Clients.RefreshToken),
        "redirect_uris", List.of("http://127.0.0.1/callback")
    ));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String redirectUri = "http://127.0.0.1:51007/callback";
    String verifier = "dpop-native-verifier-" + "x".repeat(40);
    Map<String, String> parameters = signInAt("dpop-native-app", redirectUri, verifier);
    HttpResponse<String> redeemed = kept(publicDPoPToken(publicRedeemForm("dpop-native-app", parameters.get("code"), redirectUri, verifier), tokenProof(dpopKey)));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);
    String refreshToken = json(redeemed).get("refresh_token").asString();
    String form = refreshForm(refreshToken) + "&client_id=dpop-native-app";

    assertDPoPProofRefused(kept(publicToken(form)), "The refresh token is bound by DPoP, so the client must send a DPoP proof");
    assertInvalidRefreshToken(kept(publicDPoPToken(form, tokenProof(ecKey()))));
    assertThat(eventLog()).contains("The refresh token is bound to another key than that of the DPoP proof");

    // Refused without using it up
    HttpResponse<String> refreshed = kept(publicDPoPToken(form, tokenProof(dpopKey)));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    assertThat(json(refreshed).get("token_type").asString()).isEqualTo("DPoP");
    assertThat(jkt(json(refreshed))).isEqualTo(dpopKey.computeThumbprint().toString());

    String next = refreshForm(json(refreshed).get("refresh_token").asString()) + "&client_id=dpop-native-app";
    assertDPoPProofRefused(kept(publicToken(next)), "The refresh token is bound by DPoP, so the client must send a DPoP proof");
  }

  /// A refresh token bound to a key and used before revokes the family only with a proof of the key, as it is no use
  /// to anyone without it: anyone else who has it, e.g. from a log, can't sign the user out with it
  @Test
  public void whenBoundRefreshTokenIsUsedAgainWithoutTheKeyThenNothingIsRevoked() throws Exception {
    HttpResponse<String> registered = register(Map.of(
        "client_id", "dpop-reused-native-app",
        "token_endpoint_auth_method", Clients.None,
        "grant_types", List.of(Clients.AuthorizationCode, Clients.RefreshToken),
        "redirect_uris", List.of("http://127.0.0.1/callback")
    ));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String redirectUri = "http://127.0.0.1:51009/callback";
    String verifier = "dpop-reused-native-verifier-" + "x".repeat(40);
    Map<String, String> parameters = signInAt("dpop-reused-native-app", redirectUri, verifier);
    HttpResponse<String> redeemed = kept(publicDPoPToken(publicRedeemForm("dpop-reused-native-app", parameters.get("code"), redirectUri, verifier), tokenProof(dpopKey)));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);
    String used = refreshForm(json(redeemed).get("refresh_token").asString()) + "&client_id=dpop-reused-native-app";
    HttpResponse<String> refreshed = kept(publicDPoPToken(used, tokenProof(dpopKey)));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);

    assertDPoPProofRefused(kept(publicToken(used)), "The refresh token is bound by DPoP, so the client must send a DPoP proof");
    assertInvalidRefreshToken(kept(publicDPoPToken(used, tokenProof(ecKey()))));

    String current = refreshForm(json(refreshed).get("refresh_token").asString()) + "&client_id=dpop-reused-native-app";
    HttpResponse<String> again = kept(publicDPoPToken(current, tokenProof(dpopKey)));
    assertThat(again.statusCode()).as(again.body()).isEqualTo(200);

    // With the key, it revokes the family
    assertInvalidRefreshToken(kept(publicDPoPToken(used, tokenProof(dpopKey))));
    String latest = refreshForm(json(again).get("refresh_token").asString()) + "&client_id=dpop-reused-native-app";
    assertInvalidRefreshToken(kept(publicDPoPToken(latest, tokenProof(dpopKey))));
  }

  /// A code whose refresh tokens are bound to a key revokes them, redeemed again, only with a proof of the key
  @Test
  public void whenCodeOfBoundRefreshTokensIsRedeemedAgainWithoutTheKeyThenNothingIsRevoked() throws Exception {
    HttpResponse<String> registered = register(Map.of(
        "client_id", "dpop-replayed-native-app",
        "token_endpoint_auth_method", Clients.None,
        "grant_types", List.of(Clients.AuthorizationCode, Clients.RefreshToken),
        "redirect_uris", List.of("http://127.0.0.1/callback")
    ));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String redirectUri = "http://127.0.0.1:51010/callback";
    String verifier = "dpop-replayed-native-verifier-" + "x".repeat(40);
    String code = signInAt("dpop-replayed-native-app", redirectUri, verifier).get("code");
    String redeem = publicRedeemForm("dpop-replayed-native-app", code, redirectUri, verifier);
    HttpResponse<String> redeemed = kept(publicDPoPToken(redeem, tokenProof(dpopKey)));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);

    assertInvalidGrant(publicToken(redeem));
    assertInvalidGrant(publicDPoPToken(redeem, tokenProof(ecKey())));
    String form = refreshForm(json(redeemed).get("refresh_token").asString()) + "&client_id=dpop-replayed-native-app";
    HttpResponse<String> refreshed = kept(publicDPoPToken(form, tokenProof(dpopKey)));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);

    // With the key, it revokes them
    assertInvalidGrant(publicDPoPToken(redeem, tokenProof(dpopKey)));
    String next = refreshForm(json(refreshed).get("refresh_token").asString()) + "&client_id=dpop-replayed-native-app";
    assertInvalidRefreshToken(kept(publicDPoPToken(next, tokenProof(dpopKey))));
  }

  /// A public client without DPoP has refresh tokens that are only rotated, which OAuth 2.1 section 4.3.1 allows
  @Test
  public void whenPublicClientRedeemsWithoutDPoPThenItRefreshesByItsClientId() throws Exception {
    HttpResponse<String> registered = register(Map.of(
        "client_id", "refreshing-native-app",
        "token_endpoint_auth_method", Clients.None,
        "grant_types", List.of(Clients.RefreshToken, Clients.AuthorizationCode),
        "redirect_uris", List.of("http://127.0.0.1/callback")
    ));
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String redirectUri = "http://127.0.0.1:51008/callback";
    String verifier = "refreshing-native-verifier-" + "x".repeat(40);
    Map<String, String> parameters = signInAt("refreshing-native-app", redirectUri, verifier);
    HttpResponse<String> redeemed = kept(publicToken(publicRedeemForm("refreshing-native-app", parameters.get("code"), redirectUri, verifier)));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);

    HttpResponse<String> refreshed = kept(publicToken(refreshForm(json(redeemed).get("refresh_token").asString()) + "&client_id=refreshing-native-app"));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    assertThat(json(refreshed).get("token_type").asString()).isEqualTo("Bearer");
    // Credentials of a public client are refused, as at the code redemption
    assertInvalidClient(refresh("refreshing-native-app", "a-secret", refreshForm(json(refreshed).get("refresh_token").asString())));
  }

  /// The refresh token of a confidential client is bound to it by its client authentication, and not to the key of a
  /// DPoP proof, RFC 9449 section 5
  @Test
  public void whenConfidentialClientRedeemsWithDPoPThenItsRefreshTokenIsNotBound() throws Exception {
    String secret = registerRefreshingWebApp("dpop-refreshing-app");
    String verifier = Secrets.generate();
    String code = signIn("dpop-refreshing-app", "openid", verifier);
    String form = "grant_type=authorization_code&code=" + code + "&redirect_uri=" + encode(appRedirectUri.toString()) + "&code_verifier=" + verifier;
    HttpResponse<String> redeemed = kept(dpopToken("dpop-refreshing-app", secret, form, tokenProof(dpopKey)));
    assertThat(redeemed.statusCode()).as(redeemed.body()).isEqualTo(200);
    assertThat(json(redeemed).get("token_type").asString()).isEqualTo("DPoP");

    HttpResponse<String> refreshed = refresh("dpop-refreshing-app", secret, refreshForm(json(redeemed).get("refresh_token").asString()));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    assertThat(json(refreshed).get("token_type").asString()).isEqualTo("Bearer");
  }

  private static HttpResponse<String> publicDPoPToken(String form, String proof) throws IOException, InterruptedException {
    return post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded", "DPoP", proof), form);
  }

  // Public clients, such as native apps and MCP clients

  /// Registers a public client, of the method none, at the redirect URIs
  private static JsonNode registerPublicClient(String clientId, List<String> redirectUris) throws IOException, InterruptedException {
    HttpResponse<String> response = register(Map.of(
        "client_id", clientId,
        "token_endpoint_auth_method", Clients.None,
        "grant_types", List.of(Clients.AuthorizationCode),
        "redirect_uris", redirectUris
    ));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    return json(response);
  }

  /// Signs the user in to the client at the redirect URI, and returns the parameters the client is redirected with
  private static Map<String, String> signInAt(String clientId, String redirectUri, String verifier) throws IOException, InterruptedException {
    Landing landing = browse(authorizeUri(clientId, redirectUri, "openid email", "a-state", verifier));
    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    assertThat(landing.location().toString()).startsWith(redirectUri + "?");
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    if (parameters.containsKey("code"))
      userCredentials.add(parameters.get("code"));
    return parameters;
  }

  /// A request to the token endpoint of a public client, which names itself by client_id and has no credentials
  private static HttpResponse<String> publicToken(String form) throws IOException, InterruptedException {
    return post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded"), form);
  }

  private static String publicRedeemForm(String clientId, String code, String redirectUri, String verifier) {
    return "grant_type=authorization_code&client_id=" + clientId + "&code=" + code + "&redirect_uri=" + encode(redirectUri)
        + (verifier != null ? "&code_verifier=" + verifier : "");
  }

  @Test
  public void whenPublicClientSignsUserInWithPkceAtLoopbackPortThenItGetsTokensWithoutSecret() throws Exception {
    JsonNode registered = registerPublicClient("native-app", List.of("http://127.0.0.1/callback"));
    assertThat(registered.get("token_endpoint_auth_method").asString()).isEqualTo("none");
    assertThat(registered.has("client_secret")).isFalse();
    assertThat(registered.has("client_secret_expires_at")).isFalse();
    assertThat(registered.has("jwks")).isFalse();

    // The app listens on a port the operating system gave it
    String redirectUri = "http://127.0.0.1:51004/callback";
    String verifier = "native-verifier-" + "x".repeat(40);
    Map<String, String> parameters = signInAt("native-app", redirectUri, verifier);
    assertThat(parameters).containsEntry("state", "a-state").containsKey("code");

    HttpResponse<String> response = publicToken(publicRedeemForm("native-app", parameters.get("code"), redirectUri, verifier));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JsonNode tokens = json(response);
    assertThat(tokens.get("scope").asString()).isEqualTo("openid email");
    JWTClaimsSet idToken = SignedJWT.parse(tokens.get("id_token").asString()).getJWTClaimsSet();
    assertThat(idToken.getAudience()).containsExactly("native-app");
    JWTClaimsSet accessToken = claims(tokens);
    assertThat(accessToken.getClaim("client_id")).isEqualTo("native-app");
    assertThat(userInfo(tokens.get("access_token").asString()).statusCode()).isEqualTo(200);

    // A code is redeemed once
    assertInvalidGrant(publicToken(publicRedeemForm("native-app", parameters.get("code"), redirectUri, verifier)));
  }

  @Test
  public void whenPublicClientAsksForAnotherGrantThenUnauthorizedClient() throws Exception {
    registerPublicClient("grantless-app", List.of(appRedirectUri.toString()));

    for (String form : List.of(
        "grant_type=client_credentials&client_id=grantless-app",
        exchangeForm("a-token", "audience=orders-api") + "&client_id=grantless-app"
    )) {
      HttpResponse<String> response = publicToken(form);
      assertThat(response.statusCode()).as(form).isEqualTo(400);
      assertThat(json(response).get("error").asString()).as(response.body()).isEqualTo("unauthorized_client");
    }
  }

  @Test
  public void whenPublicClientSendsNoCodeChallengeThenItIsRedirectedWithInvalidRequest() throws Exception {
    registerPublicClient("careless-app", List.of(appRedirectUri.toString()));

    assertRedirectedWithError(authorizeUri("careless-app", appRedirectUri.toString(), "openid", "no-pkce", null), "invalid_request", "no-pkce");
  }

  @Test
  public void whenPublicClientRedeemsWithoutVerifierOrWithCredentialsThenItIsRefused() throws Exception {
    registerPublicClient("strict-app", List.of(appRedirectUri.toString()));
    String verifier = "strict-verifier-" + "y".repeat(40);

    String code = signInAt("strict-app", appRedirectUri.toString(), verifier).get("code");
    assertInvalidGrant(publicToken(publicRedeemForm("strict-app", code, appRedirectUri.toString(), null)));

    // A public client has no secret, so one is a failed client authentication, which doesn't use up the code
    code = signInAt("strict-app", appRedirectUri.toString(), verifier).get("code");
    assertInvalidClient(redeem("strict-app", "a-secret", code, verifier));
    assertThat(publicToken(publicRedeemForm("strict-app", code, appRedirectUri.toString(), verifier)).statusCode()).isEqualTo(200);
  }

  @Test
  public void whenConfidentialOrUnknownClientSendsNoCredentialsThenInvalidClient() throws Exception {
    String secret = registerWebApp("confidential-app");
    String code = signIn("confidential-app", "openid", "confidential-verifier-" + "z".repeat(40));

    assertInvalidClient(publicToken(publicRedeemForm("confidential-app", code, appRedirectUri.toString(), "confidential-verifier-" + "z".repeat(40))));
    assertInvalidClient(publicToken("grant_type=client_credentials&client_id=unknown-public-app"));
    // The code isn't used up by a client which isn't authenticated
    assertThat(redeem("confidential-app", secret, code, "confidential-verifier-" + "z".repeat(40)).statusCode()).isEqualTo(200);
    assertThat(eventLog()).contains("The client authenticates with client_secret_basic, not as a public client");
  }

  @Test
  public void whenPublicClientRedeemsCodeOfAnotherClientThenItIsRefusedAndTheCodeIsNotUsedUp() throws Exception {
    registerPublicClient("thief-app", List.of(appRedirectUri.toString()));
    String secret = registerWebApp("victim-app");
    String verifier = "victim-verifier-" + "v".repeat(40);
    String code = signIn("victim-app", "openid", verifier);

    HttpResponse<String> response = publicToken(publicRedeemForm("thief-app", code, appRedirectUri.toString(), verifier));
    assertInvalidGrant(response);
    // Told as any invalid code, so that a live code can't be told from a dead one
    assertThat(json(response).get("error_description").asString()).isEqualTo("The authorization code is invalid or used");
    assertThat(eventLog()).contains("The authorization code was issued to another client");
    // The code is still the victim's to redeem
    assertThat(redeem("victim-app", secret, code, verifier).statusCode()).isEqualTo(200);
  }

  @Test
  public void whenPublicClientRegistrationIsInvalidThenBadRequest() throws Exception {
    String redirect = "\"redirect_uris\":[\"http://127.0.0.1/callback\"]";
    for (String invalid : List.of(
        "{\"client_id\":\"invalid-public\",\"token_endpoint_auth_method\":\"none\"}",
        "{\"client_id\":\"invalid-public\",\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\",\"client_credentials\"]," + redirect + "}",
        "{\"client_id\":\"invalid-public\",\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\"],\"scope\":\"a\"," + redirect + "}",
        "{\"client_id\":\"invalid-public\",\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\"],\"claims\":{\"org\":\"x\"}," + redirect + "}",
        "{\"client_id\":\"invalid-public\",\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\"],\"jwks\":{\"keys\":[]}," + redirect + "}"
    )) {
      HttpResponse<String> response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), invalid);
      assertThat(response.statusCode()).as(invalid).isEqualTo(400);
    }
  }

  @Test
  public void whenPublicClientRedirectUriIsLoopbackThenAnyPortMatchesAndOtherwiseItIsComparedExactly() throws Exception {
    registerPublicClient("loopback-app", List.of("http://127.0.0.1/callback", "http://[::1]:8080/callback", "http://localhost:3000/callback"));
    String verifier = "loopback-verifier-" + "w".repeat(40);

    assertThat(signInAt("loopback-app", "http://127.0.0.1:61234/callback", verifier)).containsKey("code");
    assertThat(signInAt("loopback-app", "http://[::1]:61235/callback", verifier)).containsKey("code");

    for (String redirectUri : List.of(
        "http://127.0.0.1:61234/other",
        "http://127.0.0.1:61234/callback?x=1",
        "http://[::1]:61235/callback#fragment",
        "https://127.0.0.1:61234/callback",
        "http://localhost:3001/callback"
    )) {
      Landing landing = browse(authorizeUri("loopback-app", redirectUri, "openid", "s", verifier));
      assertThat(landing.location()).as(redirectUri).isNull();
      assertThat(landing.page().statusCode()).as(redirectUri).isEqualTo(400);
    }

    // The loopback URIs of a confidential client are compared exactly, port included
    var body = Map.of("client_id", "loopback-web-app", "grant_types", List.of("authorization_code"), "redirect_uris", List.of("http://127.0.0.1:8080/callback"));
    HttpResponse<String> response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(body));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    Landing landing = browse(authorizeUri("loopback-web-app", "http://127.0.0.1:9999/callback", "openid", "s", verifier));
    assertThat(landing.location()).isNull();
    assertThat(landing.page().statusCode()).isEqualTo(400);
  }

  /// Registers a web app which signs users in at the redirect URI, and returns its secret
  private static String registerWebApp(String clientId) throws IOException, InterruptedException {
    var body = Map.of("client_id", clientId, "grant_types", List.of("authorization_code"), "redirect_uris", List.of(appRedirectUri.toString()));
    HttpResponse<String> response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(body));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    return json(response).get("client_secret").asString();
  }

  private static URI authorizeUri(String clientId, String redirectUri, String scope, String state, String verifier) {
    var parameters = new LinkedHashMap<String, String>();
    parameters.put("response_type", "code");
    parameters.put("client_id", clientId);
    if (redirectUri != null)
      parameters.put("redirect_uri", redirectUri);
    parameters.put("scope", scope);
    parameters.put("state", state);
    parameters.put("nonce", "n-" + state);
    if (verifier != null) {
      parameters.put("code_challenge", Secrets.hash(verifier));
      parameters.put("code_challenge_method", "S256");
    }
    return URI.create(issuer + "/authorize?" + Form.encode(parameters));
  }

  /// Signs the user in to the client, and returns the code the client gets
  private static String signIn(String clientId, String scope, String verifier) throws IOException, InterruptedException {
    Landing landing = browse(authorizeUri(clientId, appRedirectUri.toString(), scope, "a-state", verifier));
    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("state", "a-state").containsKey("code");
    userCredentials.add(parameters.get("code"));
    return parameters.get("code");
  }

  private static HttpResponse<String> redeem(String clientId, String secret, String code, String verifier) throws IOException, InterruptedException {
    String form = "grant_type=authorization_code&code=" + code + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8)
        + (verifier != null ? "&code_verifier=" + verifier : "");
    return token(clientId, secret, form);
  }

  private static HttpResponse<String> userInfo(String token) throws IOException, InterruptedException {
    return send(HttpRequest.newBuilder(uri("/userinfo")).header("Authorization", "Bearer " + token).GET().build());
  }

  private static void assertInvalidGrant(HttpResponse<String> response) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_grant");
  }

  private static void assertRedirectedWithError(URI request, String error, String state) throws IOException, InterruptedException {
    Landing landing = browse(request);
    assertThat(landing.location()).as(request.toString()).isNotNull();
    assertThat(landing.location().toString()).startsWith(appRedirectUri.toString());
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("error", error).containsEntry("state", state).doesNotContainKey("code");
  }

  /// The last request to the callback a browser sent, with its cookies, to send again
  private static HttpRequest lastCallback;

  /// Where a browser ends up: redirected to the app, or shown a page
  private record Landing(URI location, HttpResponse<String> page) {}

  /// Follows the redirects from the URI as a browser does, with the cookies of the identity provider, until it is
  /// redirected to the app or shown a page
  private static Landing browse(URI uri) throws IOException, InterruptedException {
    var cookies = new LinkedHashMap<String, String>();
    for (int hops = 0; hops < 10; hops++) {
      var request = HttpRequest.newBuilder(uri).GET();
      if (uri.getPort() == issuer.getPort() && !cookies.isEmpty())
        request.header("Cookie", String.join("; ", cookies.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).toList()));
      if (uri.getPort() == issuer.getPort() && uri.getPath().equals("/callback"))
        lastCallback = request.build();
      HttpResponse<String> response = send(request.build());
      for (String setCookie : response.headers().allValues("Set-Cookie")) {
        String pair = setCookie.split(";")[0];
        String name = pair.substring(0, pair.indexOf('='));
        String value = pair.substring(pair.indexOf('=') + 1);
        assertThat(setCookie).contains("HttpOnly").contains("SameSite=Lax").contains("Path=/callback");
        if (setCookie.contains("Max-Age=0")) {
          cookies.remove(name);
        } else {
          cookies.put(name, value);
          cookieValues.add(value);
        }
      }
      if (response.statusCode() != 302)
        return new Landing(null, response);
      URI location = uri.resolve(response.headers().firstValue("Location").orElseThrow());
      // An app of a loopback redirect URI listens on its own port, which the tests have no server at
      if (location.getHost().equals(appRedirectUri.getHost()) || Clients.loopbackHosts.contains(location.getHost()))
        return new Landing(location, null);
      uri = location;
    }
    throw new AssertionError("Too many redirects");
  }

  private static List<ImportedClient> importedClients(String partnerHash) {
    var clients = List.of(
        Map.of("client_id", "partner", "secret_hash", partnerHash, "subject", partnerSubject, "scope", "payments:read payments:write", "client_name", "A partner"),
        Map.of("client_id", "legacy", "secret_hash", legacyHash, "subject", legacySubject)
    );
    return ImportedClients.parse(DataType.objectMapper.writeValueAsString(clients), "test");
  }

  private static void assertInvalidClient(HttpResponse<String> response) {
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_client");
    assertThat(response.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).startsWith("Basic realm="));
  }

  /// Registers a client and returns its secret
  private static String register(String clientId, String scope) throws IOException, InterruptedException {
    HttpResponse<String> response = registration(clientId, scope);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    JsonNode body = json(response);
    assertThat(body.get("client_id").asString()).isEqualTo(clientId);
    assertThat(body.get("scope").asString()).isEqualTo(scope);
    return body.get("client_secret").asString();
  }

  private static HttpResponse<String> registration(String clientId, String scope) throws IOException, InterruptedException {
    return registration(clientId, scope, null, adminToken);
  }

  private static HttpResponse<String> registration(String clientId, String scope, String subject, String token) throws IOException, InterruptedException {
    var fields = new LinkedHashMap<String, String>();
    fields.put("client_id", clientId);
    fields.put("scope", scope);
    if (subject != null)
      fields.put("subject", subject);
    String body = DataType.objectMapper.writeValueAsString(fields);
    return post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + token), body);
  }

  private static JWTClaimsSet claims(JsonNode tokenResponse) throws ParseException {
    return SignedJWT.parse(tokenResponse.get("access_token").asString()).getJWTClaimsSet();
  }

  private static RSAKey rsaKey() throws JOSEException {
    return new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate();
  }

  /// Registers a client of private_key_jwt with the public key of the key
  private static HttpResponse<String> registerPrivateKeyJwt(String clientId, String scope, JWK key, Map<String, Object> claims) throws IOException, InterruptedException {
    var body = new LinkedHashMap<String, Object>();
    body.put("client_id", clientId);
    body.put("scope", scope);
    body.put("token_endpoint_auth_method", "private_key_jwt");
    body.put("jwks", DataType.objectMapper.readTree(new JWKSet(key.toPublicJWK()).toString()));
    if (!claims.isEmpty())
      body.put("claims", claims);
    HttpResponse<String> response = post("/clients", Map.of("Content-Type", "application/json", "Authorization", "Bearer " + adminToken), DataType.objectMapper.writeValueAsString(body));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    return response;
  }

  private static JWTClaimsSet.Builder assertionClaims(String clientId, String audience, Instant expiry) {
    return new JWTClaimsSet.Builder()
        .issuer(clientId)
        .subject(clientId)
        .audience(audience)
        .jwtID(UUID.randomUUID().toString())
        .issueTime(new Date())
        .expirationTime(Date.from(expiry));
  }

  /// A client assertion of the client, signed with the key, valid for the seconds
  private static String assertion(String clientId, JWK key, JWSAlgorithm algorithm, String audience, int seconds) throws JOSEException {
    return signed(key, algorithm, assertionClaims(clientId, audience, Instant.now().plusSeconds(seconds)).build());
  }

  private static String signed(JWK key, JWSAlgorithm algorithm, JWTClaimsSet claims) throws JOSEException {
    return signed(key, algorithm, null, claims);
  }

  private static String signed(JWK key, JWSAlgorithm algorithm, String type, JWTClaimsSet claims) throws JOSEException {
    var header = new JWSHeader.Builder(algorithm).keyID(key.getKeyID());
    if (type != null)
      header.type(new JOSEObjectType(type));
    var jwt = new SignedJWT(header.build(), claims);
    jwt.sign(key instanceof ECKey ec ? new ECDSASigner(ec) : new RSASSASigner((RSAKey) key));
    return jwt.serialize();
  }

  private static HttpResponse<String> assertedToken(String assertion, String form) throws IOException, InterruptedException {
    return post(
        "/token",
        Map.of("Content-Type", "application/x-www-form-urlencoded"),
        form + "&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8) + "&client_assertion=" + URLEncoder.encode(assertion, UTF_8)
    );
  }

  /// A refused client assertion is a failed client authentication, a 400 without the challenge of HTTP Basic, as the
  /// client didn't authenticate by the Authorization header and a 401 must have a challenge, whether it is refused at
  /// once or by its token request
  private static void assertAssertionRefused(HttpResponse<String> response) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_client");
    assertThat(json(response).get("error_description").asString()).isEqualTo("Client authentication failed");
  }

  private static HttpResponse<String> token(String clientId, String secret, String form) throws IOException, InterruptedException {
    return post("/token", Map.of("Content-Type", "application/x-www-form-urlencoded", "Authorization", basic(clientId, secret)), form);
  }

  /// Credentials sent more than once are an invalid request: RFC 6749 section 5.2 at the token endpoint, and RFC 6750
  /// section 3.1 with a bearer token
  @Test
  public void severalAuthorizationHeadersAreAnInvalidRequest() throws Exception {
    var token = send(HttpRequest.newBuilder(uri("/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", basic("a-client", "s3cr3t"))
        .header("Authorization", basic("b-client", "s3cr3t"))
        .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials"))
        .build());
    assertThat(token.statusCode()).isEqualTo(400);
    assertThat(json(token).get("error").asString()).isEqualTo("invalid_request");
    var userInfo = send(HttpRequest.newBuilder(uri("/userinfo"))
        .header("Authorization", "Bearer a")
        .header("Authorization", "Bearer b")
        .GET()
        .build());
    assertThat(userInfo.statusCode()).isEqualTo(400);
    assertThat(userInfo.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(v -> assertThat(v).contains("error=\"invalid_request\""));
  }

  private static String basic(String clientId, String secret) {
    String credentials = URLEncoder.encode(clientId, UTF_8) + ":" + URLEncoder.encode(secret, UTF_8);
    return "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(UTF_8));
  }

  /// The data of all the events, as text. Quoted identifiers work in both SQL Server and PostgreSQL.
  private static String eventLog() throws SQLException {
    var eventLog = new StringBuilder();
    try (
        var connection = Init.dataSource().getConnection();
        var statement = connection.createStatement();
        var rows = statement.executeQuery("SELECT Data FROM \"" + schema + "\".\"Event\"")
    ) {
      while (rows.next()) {
        byte[] data = rows.getBytes(1);
        if (data != null)
          eventLog.append(new String(data, UTF_8)).append('\n');
      }
    }
    return eventLog.toString();
  }

  private static JsonNode json(HttpResponse<String> response) {
    return DataType.objectMapper.readTree(response.body());
  }

  private static URI uri(String path) {
    return URI.create("http://localhost:" + server.port() + path);
  }

  private static HttpResponse<String> get(String path) throws IOException, InterruptedException {
    return send(HttpRequest.newBuilder(uri(path)).GET().build());
  }

  private static HttpResponse<String> post(String path, Map<String, String> headers, String body) throws IOException, InterruptedException {
    var request = HttpRequest.newBuilder(uri(path)).POST(BodyPublishers.ofString(body));
    headers.forEach(request::header);
    return send(request.build());
  }

  private static HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
    try (var client = HttpClient.newHttpClient()) {
      return client.send(request, BodyHandlers.ofString());
    }
  }

}
