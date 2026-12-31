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
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.Config.BootstrapClient;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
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

/// Runs the identity provider against the test database with two upstream providers, as configured by `UPSTREAMS`:
/// `alpha`, whose users get subjects of its id, and `beta`, which keeps the subjects of its users.
@Tag("database")
public class SeveralUpstreamsTest {

  private static final URI appRedirectUri = URI.create("https://app.example.com/callback");
  private static final String adminId = "admin";
  private static final String adminSecret = "the-secret-of-the-bootstrap-client";
  private static final String schema = UUID.randomUUID().toString();
  private static URI issuer;
  private static UpstreamStub alpha;
  private static UpstreamStub beta;
  private static StateMachine stateMachine;
  private static HttpServer.Listening server;
  private static String adminToken;

  @BeforeAll
  public static void setUp() throws Exception {
    alpha = new UpstreamStub();
    beta = new UpstreamStub();
    int port;
    try (var socket = new ServerSocket(0)) {
      port = socket.getLocalPort();
    }
    issuer = URI.create("http://localhost:" + port);
    var upstreams = List.of(
        new Config.Upstream("alpha", "Alpha <ID>", URI.create(alpha.issuer()), UpstreamStub.clientId, UpstreamStub.clientSecret, "openid email profile", false),
        new Config.Upstream("beta", "Beta", URI.create(beta.issuer()), UpstreamStub.clientId, UpstreamStub.clientSecret, "openid email profile", true)
    );
    HttpInbox inbox = Inbox.inbox(
        new Tokens.Lifetimes(Duration.ofMinutes(5), Duration.ofDays(1), null),
        new Keys(Keys.generate(), issuer, Clock.systemUTC()),
        upstreams.stream().map(upstream -> IdentityProvider.upstream(upstream, issuer)).toList(),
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
    alpha.close();
    beta.close();
    stateMachine.close();
  }

  /// The same `sub` at two providers is two users, and the claims are those of the provider chosen
  @Test
  public void whenUserSignsInWithEachUpstreamThenTheSubjectsDifferAndTheClaimsAreThoseOfTheUpstream() throws Exception {
    String secret = registerWebApp("several-webapp");
    alpha.signInAs(new UpstreamStub.User("same-sub", "ada@alpha.example.com", "Ada at Alpha"));
    beta.signInAs(new UpstreamStub.User("same-sub", "ada@beta.example.com", "Ada at Beta"));

    JWTClaimsSet atAlpha = signInAndRedeem("several-webapp", secret, "alpha");
    JWTClaimsSet atBeta = signInAndRedeem("several-webapp", secret, "beta");

    assertThat(atAlpha.getSubject()).isEqualTo("alpha|same-sub");
    assertThat(atAlpha.getStringClaim("email")).isEqualTo("ada@alpha.example.com");
    assertThat(atAlpha.getStringClaim("name")).isEqualTo("Ada at Alpha");
    // beta keeps the subjects of its users
    assertThat(atBeta.getSubject()).isEqualTo("same-sub");
    assertThat(atBeta.getStringClaim("email")).isEqualTo("ada@beta.example.com");
    assertThat(atBeta.getStringClaim("name")).isEqualTo("Ada at Beta");
  }

  /// A provider which keeps the subjects can't give a user the subject of a user of another provider, `<id>|<sub>`
  @Test
  public void whenAKeptSubjectIsOneOfAnotherUpstreamThenTheUserIsNotSignedIn() throws Exception {
    registerWebApp("colliding-webapp");
    beta.signInAs(new UpstreamStub.User("alpha|same-sub", "mallory@beta.example.com", "Mallory"));

    Landing landing = browse(authorizeUri("colliding-webapp", "beta"));

    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("error", "access_denied").containsEntry("state", "a-state").doesNotContainKey("code");
  }

  /// A `sub` is 255 characters at most, which `<id>|` before the `sub` at the provider may make it longer than
  @Test
  public void whenTheSubjectIsTooLongThenTheUserIsNotSignedIn() throws Exception {
    String secret = registerWebApp("long-sub-webapp");
    alpha.signInAs(new UpstreamStub.User("s".repeat(249), "long@alpha.example.com", "Long"));
    assertThat(signInAndRedeem("long-sub-webapp", secret, "alpha").getSubject()).hasSize(255);

    alpha.signInAs(new UpstreamStub.User("s".repeat(250), "longer@alpha.example.com", "Longer"));
    Landing landing = browse(authorizeUri("long-sub-webapp", "alpha"));

    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("error", "server_error").containsEntry("state", "a-state").doesNotContainKey("code");
    assertThat(parameters.get("error_description")).contains("too long");
  }

  /// Without `idp_hint`, the user chooses the provider on a page, whose buttons send the request again with the provider
  @Test
  public void whenNoUpstreamIsHintedThenTheUserChoosesOneOnAPage() throws Exception {
    String secret = registerWebApp("chooser-webapp");
    alpha.signInAs(new UpstreamStub.User("chosen", "grace@alpha.example.com", "Grace"));

    Landing landing = browse(authorizeUri("chooser-webapp", null));

    HttpResponse<String> page = landing.page();
    assertThat(page.statusCode()).isEqualTo(200);
    assertThat(page.headers().firstValue("Content-Type")).hasValue("text/html;charset=UTF-8");
    assertThat(page.headers().firstValue("Cache-Control")).hasValue("no-store");
    assertThat(page.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(csp -> assertThat(csp).contains("frame-ancestors 'none'"));
    // The names are escaped
    assertThat(page.body()).contains("Alpha &lt;ID&gt;").contains(">Beta<").doesNotContain("<ID>");
    Map<String, String> links = links(page.body());
    assertThat(links).containsOnlyKeys("Alpha &lt;ID&gt;", "Beta");
    assertThat(links.get("Beta")).startsWith(issuer + "/authorize?").endsWith("&amp;idp_hint=beta");

    Landing chosen = browse(URI.create(links.get("Alpha &lt;ID&gt;").replace("&amp;", "&")));

    String code = code(chosen);
    var tokens = json(redeem("chooser-webapp", secret, code));
    assertThat(SignedJWT.parse(tokens.get("id_token").asString()).getJWTClaimsSet().getSubject()).isEqualTo("alpha|chosen");
  }

  /// A request the client can't be redirected to gets the error page, not the page to choose a provider on
  @Test
  public void whenTheRequestIsInvalidThenNoUpstreamIsChosen() throws Exception {
    HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(issuer + "/authorize?response_type=code&scope=openid")).GET().build());
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).startsWith("Sign-in failed");
  }

  @Test
  public void whenAnUnknownUpstreamIsHintedThenClientIsRedirectedWithInvalidRequest() throws Exception {
    registerWebApp("unknown-hint-webapp");

    Landing landing = browse(authorizeUri("unknown-hint-webapp", "gamma"));

    assertThat(landing.location()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("error", "invalid_request").containsEntry("state", "a-state").doesNotContainKey("code");
    assertThat(parameters.get("error_description")).contains("idp_hint");
  }

  /// Each provider redirects to its own callback, and the cookie of a sign-in is sent to the callback of the provider
  /// chosen only, so a user brought back to the callback of another provider, as by an attacker mixing them up, is
  /// refused, and the code is redeemed at no provider
  @Test
  public void whenUserReturnsToTheCallbackOfAnotherUpstreamThenRefused() throws Exception {
    registerWebApp("mixed-up-webapp");
    var cookies = new CookieJar();
    var first = cookies.send(authorizeUri("mixed-up-webapp", "alpha"));
    assertThat(first.statusCode()).isEqualTo(302);
    assertThat(first.headers().firstValue("Set-Cookie")).hasValueSatisfying(c -> assertThat(c).startsWith(Endpoints.cookiePrefix + "alpha_").contains("Path=/callback/alpha;"));
    var atAlpha = send(HttpRequest.newBuilder(URI.create(first.headers().firstValue("Location").orElseThrow())).GET().build());
    URI callback = URI.create(atAlpha.headers().firstValue("Location").orElseThrow());
    assertThat(callback.getPath()).isEqualTo("/callback/alpha");
    int alphaRedemptions = alpha.tokenRequests.get();
    int betaRedemptions = beta.tokenRequests.get();

    var response = cookies.send(URI.create(issuer + "/callback/beta?" + callback.getRawQuery()));

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).contains("another browser");
    assertThat(alpha.tokenRequests.get()).isEqualTo(alphaRedemptions);
    assertThat(beta.tokenRequests.get()).isEqualTo(betaRedemptions);
  }

  /// The callback of a provider reads only the cookie named after it, so a sign-in started with another provider is
  /// refused there even if the browser sends its cookie, as it does one set with `Path=/callback` before there were
  /// several providers
  @Test
  public void whenTheCookieOfAnotherUpstreamIsSentToACallbackThenRefused() throws Exception {
    registerWebApp("cookie-webapp");
    var first = send(HttpRequest.newBuilder(authorizeUri("cookie-webapp", "alpha")).GET().build());
    assertThat(first.statusCode()).isEqualTo(302);
    String cookie = first.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
    String secret = cookie.substring(cookie.indexOf('=') + 1);
    var atAlpha = send(HttpRequest.newBuilder(URI.create(first.headers().firstValue("Location").orElseThrow())).GET().build());
    URI callback = URI.create(atAlpha.headers().firstValue("Location").orElseThrow());
    String state = Form.parse(callback.getRawQuery().getBytes(UTF_8)).get("state");
    int alphaRedemptions = alpha.tokenRequests.get();
    int betaRedemptions = beta.tokenRequests.get();

    var response = send(HttpRequest.newBuilder(URI.create(issuer + "/callback/beta?" + callback.getRawQuery()))
        .header("Cookie", cookie + "; " + Endpoints.cookiePrefix + state + "=" + secret)
        .GET()
        .build());

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).contains("another browser");
    assertThat(alpha.tokenRequests.get()).isEqualTo(alphaRedemptions);
    assertThat(beta.tokenRequests.get()).isEqualTo(betaRedemptions);
  }

  /// The authorization is signed in only by the provider it chose: one started with `alpha` isn't signed in by a user of
  /// `beta`, even if the cookie of `beta`'s callback for it was planted in the browser, e.g. by a sibling site, and the
  /// code is redeemed at no provider
  @Test
  public void whenASignInOfAnotherUpstreamReachesTheAuthorizationThenTheUserIsNotSignedIn() throws Exception {
    registerWebApp("planted-webapp");
    beta.signInAs(new UpstreamStub.User("planted", "eve@beta.example.com", "Eve"));
    var startedWithAlpha = send(HttpRequest.newBuilder(authorizeUri("planted-webapp", "alpha")).GET().build());
    String authorization = Form.parse(URI.create(startedWithAlpha.headers().firstValue("Location").orElseThrow()).getRawQuery().getBytes(UTF_8)).get("state");
    // A sign-in of the attacker's own with beta, whose code and secret are brought to the authorization
    var startedWithBeta = send(HttpRequest.newBuilder(authorizeUri("planted-webapp", "beta")).GET().build());
    String cookie = startedWithBeta.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
    String secret = cookie.substring(cookie.indexOf('=') + 1);
    var atBeta = send(HttpRequest.newBuilder(URI.create(startedWithBeta.headers().firstValue("Location").orElseThrow())).GET().build());
    String code = Form.parse(URI.create(atBeta.headers().firstValue("Location").orElseThrow()).getRawQuery().getBytes(UTF_8)).get("code");
    int betaRedemptions = beta.tokenRequests.get();

    var response = send(HttpRequest.newBuilder(URI.create(issuer + "/callback/beta?state=" + authorization + "&code=" + URLEncoder.encode(code, UTF_8)))
        .header("Cookie", Endpoints.cookieName("beta", authorization) + "=" + secret)
        .GET()
        .build());

    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(response.body()).startsWith("Sign-in failed");
    assertThat(beta.tokenRequests.get()).isEqualTo(betaRedemptions);
  }

  /// With several providers, each has its callback at `/callback/<id>`, and there is no `/callback` of the only one
  @Test
  public void whenSeveralUpstreamsAreConfiguredThenOnlyTheirCallbacksAreServed() throws Exception {
    assertThat(send(HttpRequest.newBuilder(URI.create(issuer + "/callback?state=" + UUID.randomUUID())).GET().build()).statusCode()).isEqualTo(404);
    assertThat(send(HttpRequest.newBuilder(URI.create(issuer + "/callback/gamma?state=" + UUID.randomUUID())).GET().build()).statusCode()).isEqualTo(404);
    var withoutCookie = send(HttpRequest.newBuilder(URI.create(issuer + "/callback/alpha?state=" + UUID.randomUUID())).GET().build());
    assertThat(withoutCookie.statusCode()).isEqualTo(400);
  }

  /// Signs the user in at the provider, redeems the code, and returns the claims of the ID token
  private static JWTClaimsSet signInAndRedeem(String clientId, String secret, String upstream) throws Exception {
    String code = code(browse(authorizeUri(clientId, upstream)));
    var response = redeem(clientId, secret, code);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return SignedJWT.parse(json(response).get("id_token").asString()).getJWTClaimsSet();
  }

  private static String code(Landing landing) {
    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("state", "a-state").containsKey("code");
    return parameters.get("code");
  }

  /// The links of the page by their text
  private static Map<String, String> links(String page) {
    var links = new LinkedHashMap<String, String>();
    Matcher matcher = Pattern.compile("<a href=\"([^\"]*)\">([^<]*)</a>").matcher(page);
    while (matcher.find())
      links.put(matcher.group(2), matcher.group(1));
    return links;
  }

  private static String registerWebApp(String clientId) throws IOException, InterruptedException {
    var body = Map.of("client_id", clientId, "grant_types", List.of("authorization_code"), "redirect_uris", List.of(appRedirectUri.toString()));
    var request = HttpRequest.newBuilder(URI.create(issuer + "/clients"))
        .header("Content-Type", "application/json")
        .header("Authorization", "Bearer " + adminToken)
        .POST(BodyPublishers.ofString(DataType.objectMapper.writeValueAsString(body)))
        .build();
    HttpResponse<String> response = send(request);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    return json(response).get("client_secret").asString();
  }

  /// @param upstream the `idp_hint`, or null for none
  private static URI authorizeUri(String clientId, String upstream) {
    var parameters = new LinkedHashMap<String, String>();
    parameters.put("response_type", "code");
    parameters.put("client_id", clientId);
    parameters.put("redirect_uri", appRedirectUri.toString());
    parameters.put("scope", "openid email profile");
    parameters.put("state", "a-state");
    parameters.put("nonce", "a-nonce");
    parameters.put("code_challenge", Secrets.hash("a-verifier-of-at-least-43-characters-for-pkce-s256"));
    parameters.put("code_challenge_method", "S256");
    if (upstream != null)
      parameters.put("idp_hint", upstream);
    return URI.create(issuer + "/authorize?" + Form.encode(parameters));
  }

  private static HttpResponse<String> redeem(String clientId, String secret, String code) throws IOException, InterruptedException {
    String form = "grant_type=authorization_code&code=" + code + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8)
        + "&code_verifier=a-verifier-of-at-least-43-characters-for-pkce-s256";
    return token(clientId, secret, form);
  }

  private static HttpResponse<String> token(String clientId, String secret, String form) throws IOException, InterruptedException {
    String credentials = URLEncoder.encode(clientId, UTF_8) + ":" + URLEncoder.encode(secret, UTF_8);
    return send(HttpRequest.newBuilder(URI.create(issuer + "/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(UTF_8)))
        .POST(BodyPublishers.ofString(form))
        .build());
  }

  /// Where a browser ends up: redirected to the app, or shown a page
  private record Landing(URI location, HttpResponse<String> page) {}

  /// The cookies of the identity provider, sent as a browser sends them: only to the paths they are for
  private static final class CookieJar {

    private record Cookie(String value, String path) {}

    private final Map<String, Cookie> cookies = new LinkedHashMap<>();

    HttpResponse<String> send(URI uri) throws IOException, InterruptedException {
      var request = HttpRequest.newBuilder(uri).GET();
      if (uri.getPort() == issuer.getPort()) {
        List<String> sent = cookies.entrySet().stream()
            .filter(e -> uri.getPath().equals(e.getValue().path()) || uri.getPath().startsWith(e.getValue().path() + "/"))
            .map(e -> e.getKey() + "=" + e.getValue().value())
            .toList();
        if (!sent.isEmpty())
          request.header("Cookie", String.join("; ", sent));
      }
      HttpResponse<String> response = SeveralUpstreamsTest.send(request.build());
      for (String setCookie : response.headers().allValues("Set-Cookie")) {
        String pair = setCookie.split(";")[0];
        String name = pair.substring(0, pair.indexOf('='));
        Matcher path = Pattern.compile("Path=([^;]*)").matcher(setCookie);
        assertThat(path.find()).isTrue();
        if (setCookie.contains("Max-Age=0"))
          cookies.remove(name);
        else
          cookies.put(name, new Cookie(pair.substring(pair.indexOf('=') + 1), path.group(1)));
      }
      return response;
    }

  }

  /// Follows the redirects from the URI as a browser does, with the cookies of the identity provider, until it is
  /// redirected to the app or shown a page
  private static Landing browse(URI uri) throws IOException, InterruptedException {
    var cookies = new CookieJar();
    for (int hops = 0; hops < 10; hops++) {
      HttpResponse<String> response = cookies.send(uri);
      if (response.statusCode() != 302)
        return new Landing(null, response);
      URI location = uri.resolve(response.headers().firstValue("Location").orElseThrow());
      if (location.getHost().equals(appRedirectUri.getHost()))
        return new Landing(location, null);
      uri = location;
    }
    throw new AssertionError("Too many redirects");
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
