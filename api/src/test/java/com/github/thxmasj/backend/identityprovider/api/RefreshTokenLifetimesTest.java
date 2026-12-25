package com.github.thxmasj.backend.identityprovider.api;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.StateMachine;
import com.github.thxmasj.backend.core.test.Init;
import com.github.thxmasj.backend.http.inbox.Form;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.HttpServer;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.Config.BootstrapClient;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/// Runs the identity provider against the test database with refresh tokens of short lifetimes, so that they expire
/// while the tests wait: those of a sign-in may be used for 6 seconds, and each one for 2 seconds after it was issued.
/// Times are compared in whole seconds, a refresh token being expired a whole second after its limit, so a wait of 3.1
/// seconds ends 3 or 4 whole seconds after a refresh token was issued: past its idle timeout, and still 2 seconds within
/// the lifetime of its sign-in, which is checked first, so that each test sees the expiry it is about.
@Tag("database")
public class RefreshTokenLifetimesTest {

  private static final URI appRedirectUri = URI.create("https://app.example.com/callback");
  private static final String adminId = "admin";
  private static final String adminSecret = "the-secret-of-the-bootstrap-client";
  private static final String verifier = "a-verifier-of-at-least-43-characters-for-pkce-s256";
  private static final Tokens.Lifetimes lifetimes = new Tokens.Lifetimes(Duration.ofMinutes(5), Duration.ofSeconds(6), Duration.ofSeconds(2));
  private static final String schema = UUID.randomUUID().toString();
  private static URI issuer;
  private static UpstreamStub upstream;
  private static StateMachine stateMachine;
  private static HttpServer.Listening server;
  private static String adminToken;

  @BeforeAll
  public static void setUp() throws Exception {
    upstream = new UpstreamStub();
    int port;
    try (var socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    }
    issuer = URI.create("http://localhost:" + port);
    var upstreamConfig = new Config.Upstream(null, null, URI.create(upstream.issuer()), UpstreamStub.clientId, UpstreamStub.clientSecret, "openid email profile", true);
    HttpInbox inbox = Inbox.inbox(
        lifetimes,
        new Keys(Keys.generate(), issuer, Clock.systemUTC()),
        List.of(IdentityProvider.upstream(upstreamConfig, issuer)),
        Map.of(),
        new JdkHttpClient()
    );
    stateMachine = Init.stateMachine(schema, inbox.entityTypes());
    IdentityProvider.bootstrap(stateMachine, inbox, new BootstrapClient(adminId, adminSecret));
    server = IdentityProvider.serve(stateMachine, inbox, port);
    adminToken = json(token(adminId, adminSecret, "grant_type=client_credentials")).get("access_token").asString();
  }

  @AfterAll
  public static void tearDown() throws Exception {
    server.close();
    upstream.close();
    stateMachine.close();
  }

  /// A refresh token not used within the idle timeout has expired, though the sign-in's haven't
  @Test
  public void whenRefreshTokenIsNotUsedInTimeThenItHasExpired() throws Exception {
    String secret = registerRefreshingWebApp("idle-app");
    String refreshToken = signedIn("idle-app", secret);

    Thread.sleep(3_100);

    assertRefused(refresh("idle-app", secret, refreshToken));
    assertThat(eventLog()).contains("The refresh token has expired, as it wasn't used in time");
  }

  /// The refresh tokens of a sign-in expire with the lifetime since the user signed in, however often they are used,
  /// so that refreshing doesn't keep a user signed in for good
  @Test
  public void whenTheSignInIsOlderThanTheLifetimeThenItsRefreshTokensHaveExpired() throws Exception {
    String secret = registerRefreshingWebApp("lifetime-app");
    String refreshToken = signedIn("lifetime-app", secret);

    Thread.sleep(1_100);
    HttpResponse<String> response = refresh("lifetime-app", secret, refreshToken);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    // Within the idle timeout each time, until the lifetime of the sign-in has passed, which takes 7 whole seconds
    for (int attempt = 0; attempt < 10 && response.statusCode() == 200; attempt++) {
      Thread.sleep(1_100);
      response = refresh("lifetime-app", secret, json(response).get("refresh_token").asString());
    }

    assertRefused(response);
    assertThat(eventLog()).contains("The refresh tokens of the sign-in have expired");
  }

  private static void assertRefused(HttpResponse<String> response) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_grant");
    assertThat(json(response).get("error_description").asString()).isEqualTo("The refresh token is invalid or revoked");
  }

  private static String registerRefreshingWebApp(String clientId) throws IOException, InterruptedException {
    var body = Map.of(
        "client_id", clientId,
        "grant_types", List.of(Clients.AuthorizationCode, Clients.RefreshToken),
        "redirect_uris", List.of(appRedirectUri.toString())
    );
    HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(issuer + "/clients"))
        .header("Content-Type", "application/json")
        .header("Authorization", "Bearer " + adminToken)
        .POST(BodyPublishers.ofString(DataType.objectMapper.writeValueAsString(body)))
        .build());
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    return json(response).get("client_secret").asString();
  }

  /// Signs the user in to the web app, redeems the code, and returns the refresh token
  private static String signedIn(String clientId, String secret) throws IOException, InterruptedException {
    String form = "grant_type=authorization_code&code=" + code(clientId) + "&redirect_uri=" + encode(appRedirectUri.toString()) + "&code_verifier=" + verifier;
    HttpResponse<String> response = token(clientId, secret, form);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return json(response).get("refresh_token").asString();
  }

  private static HttpResponse<String> refresh(String clientId, String secret, String refreshToken) throws IOException, InterruptedException {
    return token(clientId, secret, "grant_type=refresh_token&refresh_token=" + encode(refreshToken));
  }

  /// The code the web app is redirected with, once the user has signed in at the upstream provider
  private static String code(String clientId) throws IOException, InterruptedException {
    var parameters = new LinkedHashMap<String, String>();
    parameters.put("response_type", "code");
    parameters.put("client_id", clientId);
    parameters.put("redirect_uri", appRedirectUri.toString());
    parameters.put("scope", "openid email");
    parameters.put("state", "a-state");
    parameters.put("code_challenge", Secrets.hash(verifier));
    parameters.put("code_challenge_method", "S256");
    URI location = browse(URI.create(issuer + "/authorize?" + Form.encode(parameters)));
    Map<String, String> redirected = Form.parse(location.getRawQuery().getBytes(UTF_8));
    assertThat(redirected).containsKey("code");
    return redirected.get("code");
  }

  /// Follows the redirects from the URI as a browser does, with the cookies of the identity provider, until it is
  /// redirected to the app
  private static URI browse(URI uri) throws IOException, InterruptedException {
    var cookies = new LinkedHashMap<String, String>();
    for (int hops = 0; hops < 10; hops++) {
      var request = HttpRequest.newBuilder(uri).GET();
      if (uri.getPort() == issuer.getPort() && !cookies.isEmpty())
        request.header("Cookie", String.join("; ", cookies.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).toList()));
      HttpResponse<String> response = send(request.build());
      for (String setCookie : response.headers().allValues("Set-Cookie")) {
        Matcher pair = Pattern.compile("^([^=]+)=([^;]*)").matcher(setCookie);
        if (pair.find())
          cookies.put(pair.group(1), pair.group(2));
      }
      assertThat(response.statusCode()).as(response.body()).isEqualTo(302);
      URI location = uri.resolve(response.headers().firstValue("Location").orElseThrow());
      if (location.getHost().equals(appRedirectUri.getHost()))
        return location;
      uri = location;
    }
    throw new AssertionError("Too many redirects");
  }

  private static HttpResponse<String> token(String clientId, String secret, String form) throws IOException, InterruptedException {
    String credentials = URLEncoder.encode(clientId, UTF_8) + ":" + URLEncoder.encode(secret, UTF_8);
    return send(HttpRequest.newBuilder(URI.create(issuer + "/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(UTF_8)))
        .POST(BodyPublishers.ofString(form))
        .build());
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

  private static String encode(String value) {
    return URLEncoder.encode(value, UTF_8);
  }

  private static JsonNode json(HttpResponse<String> response) {
    return DataType.objectMapper.readTree(response.body());
  }

  private static HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
    try (var client = HttpClient.newHttpClient()) {
      return client.send(request, BodyHandlers.ofString());
    }
  }

}
