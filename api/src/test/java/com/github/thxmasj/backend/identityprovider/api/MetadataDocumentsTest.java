package com.github.thxmasj.backend.identityprovider.api;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.StateMachine;
import com.github.thxmasj.backend.core.test.Init;
import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.inbox.Form;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.HttpServer;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.Config.BootstrapClient;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.net.ConnectException;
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
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;

/// Runs the identity provider against the test database with clients identified by Client ID Metadata Documents, as
/// configured by `CLIENT_ID_METADATA_DOCUMENTS=any`: those of the trusted hosts sign users in without asking them, and
/// the users of others are asked to allow the client. The documents are served by a stub of the HTTP client the
/// identity provider fetches them with.
@Tag("database")
public class MetadataDocumentsTest {

  private static final URI appRedirectUri = URI.create("https://app.example.com/callback");
  private static final String verifier = "a-verifier-of-at-least-43-characters-for-pkce-s256";
  private static final String adminId = "admin";
  private static final String adminSecret = "the-secret-of-the-bootstrap-client";
  private static final String schema = UUID.randomUUID().toString();
  private static URI issuer;
  private static UpstreamStub upstream;
  private static StateMachine stateMachine;
  private static HttpServer.Listening server;
  private static final Documents documents = new Documents();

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
        new Tokens.Lifetimes(Duration.ofMinutes(5), Duration.ofDays(1), null),
        new Keys(Keys.generate(), issuer, Clock.systemUTC()),
        List.of(IdentityProvider.upstream(upstreamConfig, issuer)),
        Map.of(),
        new JdkHttpClient(),
        new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of("trusted.example.com", "*.agents.example.com")),
        documents
    );
    stateMachine = Init.stateMachine(schema, inbox.entityTypes());
    IdentityProvider.bootstrap(stateMachine, inbox, new BootstrapClient(adminId, adminSecret));
    server = IdentityProvider.serve(stateMachine, inbox, port);
  }

  @AfterAll
  public static void tearDown() throws Exception {
    server.close();
    upstream.close();
    stateMachine.close();
  }

  @Test
  public void whenMetadataIsFetchedThenClientIdMetadataDocumentsAreSupported() throws Exception {
    JsonNode metadata = json(send(HttpRequest.newBuilder(URI.create(issuer + "/.well-known/oauth-authorization-server")).GET().build()));
    assertThat(metadata.get("client_id_metadata_document_supported").asBoolean()).isTrue();
  }

  /// A public client of a trusted host signs the user in without the user being asked, redeems the code with its
  /// client id alone, and refreshes, with the document as it was fetched the first time
  @Test
  public void whenAClientOfATrustedHostSignsInThenTheUserIsNotAskedAndTheClientRedeemsAndRefreshes() throws Exception {
    String clientId = "https://trusted.example.com/oauth/client.json";
    documents.serve(clientId, document(clientId, "Trusted agent", List.of(appRedirectUri.toString()), Map.of("grant_types", List.of("authorization_code", "refresh_token"))), "max-age=60");
    upstream.signInAs(new UpstreamStub.User("trusted-user", "ada@example.com", "Ada"));

    String code = code(browse(authorizeUri(clientId, appRedirectUri.toString())));
    var tokens = json(publicToken(clientId, "grant_type=authorization_code&code=" + code + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8) + "&code_verifier=" + verifier));

    JWTClaimsSet idToken = SignedJWT.parse(tokens.get("id_token").asString()).getJWTClaimsSet();
    assertThat(idToken.getAudience()).containsExactly(clientId);
    assertThat(idToken.getSubject()).isEqualTo("trusted-user");
    assertThat(SignedJWT.parse(tokens.get("access_token").asString()).getJWTClaimsSet().getStringClaim("client_id")).isEqualTo(clientId);
    var refreshed = publicToken(clientId, "grant_type=refresh_token&refresh_token=" + URLEncoder.encode(tokens.get("refresh_token").asString(), UTF_8));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    assertThat(documents.fetches(clientId)).isEqualTo(1);
  }

  /// A document is used as it was fetched while its copy is valid, and fetched again after, as its caching headers say
  @Test
  public void whenTheCachedDocumentIsValidThenItIsNotFetchedAgain() throws Exception {
    String cached = "https://trusted.example.com/cached.json";
    documents.serve(cached, document(cached, "Cached", List.of(appRedirectUri.toString()), Map.of()), "max-age=60");
    String uncached = "https://trusted.example.com/uncached.json";
    documents.serve(uncached, document(uncached, "Uncached", List.of(appRedirectUri.toString()), Map.of()), "no-store");

    code(browse(authorizeUri(cached, appRedirectUri.toString())));
    code(browse(authorizeUri(cached, appRedirectUri.toString())));
    code(browse(authorizeUri(uncached, appRedirectUri.toString())));
    code(browse(authorizeUri(uncached, appRedirectUri.toString())));

    assertThat(documents.fetches(cached)).isEqualTo(1);
    assertThat(documents.fetches(uncached)).isEqualTo(2);
  }

  /// A response with `Expires` and no `Date` is cached until `Expires`, from when it was received, RFC 9110 section
  /// 6.6.1, so an `Expires` in the past is fetched again at once, and one ahead is not
  @Test
  public void whenTheDocumentExpiresWithoutADateThenItIsCachedUntilItExpires() throws Exception {
    String expired = "https://trusted.example.com/expired.json";
    documents.serveWithHeaders(expired, document(expired, "Expired", List.of(appRedirectUri.toString()), Map.of()), "Expires", "Thu, 01 Jan 1970 00:00:00 GMT");
    String later = "https://trusted.example.com/later.json";
    String inAnHour = DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC).plusHours(1));
    documents.serveWithHeaders(later, document(later, "Later", List.of(appRedirectUri.toString()), Map.of()), "Expires", inAnHour);

    code(browse(authorizeUri(expired, appRedirectUri.toString())));
    code(browse(authorizeUri(expired, appRedirectUri.toString())));
    code(browse(authorizeUri(later, appRedirectUri.toString())));
    code(browse(authorizeUri(later, appRedirectUri.toString())));

    assertThat(documents.fetches(expired)).isEqualTo(2);
    assertThat(documents.fetches(later)).isEqualTo(1);
  }

  /// A client changed by its document is as the document says when it is fetched again: a redirect URI it no longer has
  /// is refused
  @Test
  public void whenTheDocumentIsFetchedAgainThenTheClientIsAsItSaysNow() throws Exception {
    String clientId = "https://trusted.example.com/changing.json";
    documents.serve(clientId, document(clientId, "Changing", List.of(appRedirectUri.toString()), Map.of()), "no-store");
    code(browse(authorizeUri(clientId, appRedirectUri.toString())));
    documents.serve(clientId, document(clientId, "Changing", List.of("https://other.example.com/callback"), Map.of()), "no-store");

    var page = browse(authorizeUri(clientId, appRedirectUri.toString())).page();

    assertThat(page.statusCode()).isEqualTo(400);
    assertThat(page.body()).contains("redirect URI is not registered");
  }

  /// The users of a client whose host isn't trusted are asked first, on a page with its name and host
  @Test
  public void whenAClientOfAnotherHostSignsInThenTheUserAllowsItFirst() throws Exception {
    String clientId = "https://untrusted.example.net/client";
    documents.serve(clientId, document(clientId, "Agent <b>X</b>", List.of(appRedirectUri.toString()), Map.of()), null);
    upstream.signInAs(new UpstreamStub.User("consenting-user", "grace@example.com", "Grace"));
    var cookies = new CookieJar();

    HttpResponse<String> page = cookies.send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());

    assertThat(page.statusCode()).isEqualTo(200);
    assertThat(page.headers().firstValue("Content-Type")).hasValue("text/html;charset=UTF-8");
    assertThat(page.headers().firstValue("Cache-Control")).hasValue("no-store");
    assertThat(page.headers().firstValue("Content-Security-Policy")).hasValueSatisfying(csp -> assertThat(csp).contains("frame-ancestors 'none'"));
    assertThat(page.headers().firstValue("Set-Cookie")).hasValueSatisfying(cookie -> assertThat(cookie).contains("Path=" + Endpoints.consentPath + ";").contains("SameSite=Strict"));
    assertThat(page.body()).contains("Agent &lt;b&gt;X&lt;/b&gt;").doesNotContain("<b>X</b>").contains("untrusted.example.net")
        .doesNotContain("program on this computer").doesNotContain("be able to use");
    // The code goes to the app, on another host than the client id's, which the user is told
    assertThat(page.body()).contains("sent on to <strong>app.example.com</strong>, not to <strong>untrusted.example.net</strong>");

    Landing landing = answer(cookies, page.body(), "allow");

    String code = code(landing);
    var tokens = publicToken(clientId, "grant_type=authorization_code&code=" + code + "&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8) + "&code_verifier=" + verifier);
    assertThat(tokens.statusCode()).as(tokens.body()).isEqualTo(200);
    assertThat(SignedJWT.parse(json(tokens).get("id_token").asString()).getJWTClaimsSet().getSubject()).isEqualTo("consenting-user");
  }

  @Test
  public void whenTheUserDoesNotAllowTheClientThenItIsToldAccessDenied() throws Exception {
    String clientId = "https://untrusted.example.net/denied";
    documents.serve(clientId, document(clientId, null, List.of(appRedirectUri.toString()), Map.of()), null);
    var cookies = new CookieJar();
    HttpResponse<String> page = cookies.send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());
    assertThat(page.body()).contains("An application at <strong>untrusted.example.net</strong>");

    Landing landing = answer(cookies, page.body(), "deny");

    assertThat(landing.location()).as(() -> landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("error", "access_denied").containsEntry("state", "a-state").doesNotContainKey("code");
  }

  /// The answer must come from the browser the page was shown in, with the cookie of the page, so that another site, or
  /// a link, can't answer for the user
  @Test
  public void whenTheAnswerHasNoCookieOfThePageThenItIsRefused() throws Exception {
    String clientId = "https://untrusted.example.net/forged";
    documents.serve(clientId, document(clientId, "Forged", List.of(appRedirectUri.toString()), Map.of()), null);
    HttpResponse<String> page = send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());
    Map<String, String> fields = hiddenFields(page.body());

    HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(issuer + Endpoints.consentPath))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(BodyPublishers.ofString("authorization=" + fields.get("authorization") + "&token=" + fields.get("token") + "&decision=allow"))
        .build());

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.body()).startsWith("Sign-in failed");
  }

  /// The token must be that of the page shown, which the authorization has the hash of, so that someone who knows the
  /// authorization can't answer for the user by making up a token and a cookie to match. The page can still be answered.
  @Test
  public void whenTheTokenIsMadeUpThenTheAnswerIsRefused() throws Exception {
    String clientId = "https://untrusted.example.net/made-up";
    documents.serve(clientId, document(clientId, "Made up", List.of(appRedirectUri.toString()), Map.of()), null);
    upstream.signInAs(new UpstreamStub.User("made-up-user", "heidi@example.com", "Heidi"));
    var cookies = new CookieJar();
    HttpResponse<String> page = cookies.send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());
    String authorization = hiddenFields(page.body()).get("authorization");

    HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(issuer + Endpoints.consentPath))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Cookie", Endpoints.consentCookieName(authorization) + "=made-up")
        .POST(BodyPublishers.ofString("authorization=" + authorization + "&token=made-up&decision=allow"))
        .build());

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.headers().firstValue("Location")).isEmpty();
    assertThat(response.body()).contains("not of the consent page");
    code(answer(cookies, page.body(), "allow"));
  }

  /// The redirect URI of a client whose host isn't trusted is anyone's, who publishes a document, so an invalid request
  /// is answered with an error page rather than redirected to it before the user allows the client
  @Test
  public void whenTheRequestOfAClientOfAnotherHostIsInvalidThenItIsNotRedirected() throws Exception {
    String clientId = "https://untrusted.example.net/redirector";
    documents.serve(clientId, document(clientId, "Redirector", List.of(appRedirectUri.toString()), Map.of()), null);
    String authorize = authorizeUri(clientId, appRedirectUri.toString()).toString();

    for (String uri : List.of(
        authorize.replace("response_type=code", "response_type=token"),
        authorize.replaceAll("&code_challenge=[^&]*&code_challenge_method=S256", ""),
        authorize + "&prompt=none",
        authorize + "&resource=" + URLEncoder.encode("https://unknown.example.com", UTF_8)
    )) {
      HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(uri)).GET().build());
      assertThat(response.statusCode()).as(uri).isEqualTo(400);
      assertThat(response.headers().firstValue("Location")).as(uri).isEmpty();
    }
  }

  /// A user who clicks Continue twice sends the answer twice, with the cookie of the page both times, and the browser
  /// shows the response of the last: it sends the user to the upstream provider again, as the authorization still waits
  /// for the user to sign in, with a sign-in cookie which replaces that of the first, so the sign-in goes on
  @Test
  public void whenTheUserAllowsTwiceThenTheLastAnswerSignsIn() throws Exception {
    Page page = consentPage("https://untrusted.example.net/twice");
    upstream.signInAs(new UpstreamStub.User("twice-user", "ivan@example.com", "Ivan"));
    assertThat(send(page.answer("allow")).statusCode()).isEqualTo(302);

    var browser = new CookieJar();
    HttpResponse<String> again = browser.send(page.answer("allow"));

    assertThat(again.statusCode()).isEqualTo(302);
    code(follow(browser, URI.create(issuer + Endpoints.consentPath), again));
  }

  /// A user who clicks Continue again once the response of the first has arrived, e.g. while the upstream provider's page
  /// loads, answers in the same browser, whose cookies the first response has set, and still signs in
  @Test
  public void whenTheUserAllowsAgainAfterTheFirstResponseThenTheLastAnswerSignsIn() throws Exception {
    String clientId = "https://untrusted.example.net/after-response";
    documents.serve(clientId, document(clientId, "Agent", List.of(appRedirectUri.toString()), Map.of()), null);
    upstream.signInAs(new UpstreamStub.User("impatient-user", "kim@example.com", "Kim"));
    var browser = new CookieJar();
    HttpResponse<String> page = browser.send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());
    HttpRequest answer = answerRequest(page.body(), "allow");
    assertThat(browser.send(answer).statusCode()).isEqualTo(302);

    HttpResponse<String> again = browser.send(answer);

    assertThat(again.statusCode()).as(again.body()).isEqualTo(302);
    code(follow(browser, URI.create(issuer + Endpoints.consentPath), again));
  }

  /// Clicking Cancel twice tells the client `access_denied` again
  @Test
  public void whenTheUserCancelsTwiceThenTheClientIsToldAccessDeniedAgain() throws Exception {
    Page page = consentPage("https://untrusted.example.net/cancel-twice");
    assertThat(send(page.answer("deny")).statusCode()).isEqualTo(302);

    HttpResponse<String> again = send(page.answer("deny"));

    assertThat(again.statusCode()).isEqualTo(302);
    URI location = URI.create(again.headers().firstValue("Location").orElseThrow());
    assertThat(location.getHost()).isEqualTo(appRedirectUri.getHost());
    assertThat(Form.parse(location.getRawQuery().getBytes(UTF_8))).containsEntry("error", "access_denied").containsEntry("state", "a-state");
  }

  /// A second answer which isn't the first, or comes after the user signed in, can't be repeated, and is answered with
  /// an error page rather than a bare refusal, and one with another token than that of the page is refused
  @Test
  public void whenTheSecondAnswerCannotBeRepeatedThenItIsAnErrorPage() throws Exception {
    Page changed = consentPage("https://untrusted.example.net/changed");
    assertThat(send(changed.answer("allow")).statusCode()).isEqualTo(302);
    assertErrorPage(send(changed.answer("deny")), "answered already");
    assertErrorPage(send(changed.withToken("made-up").answer("allow")), "not of the consent page");

    Page signedIn = consentPage("https://untrusted.example.net/signed-in");
    upstream.signInAs(new UpstreamStub.User("signed-in-user", "judy@example.com", "Judy"));
    var browser = new CookieJar();
    code(follow(browser, URI.create(issuer + Endpoints.consentPath), browser.send(signedIn.answer("allow"))));
    assertErrorPage(send(signedIn.answer("allow")), "answered already");
  }

  /// A consent page of a client, as the browser has it: the authorization, the token and the cookie of the page
  private record Page(String authorization, String token, String cookie) {

    Page withToken(String token) {
      return new Page(authorization, token, Endpoints.consentCookieName(authorization) + "=" + token);
    }

    HttpRequest answer(String decision) {
      return HttpRequest.newBuilder(URI.create(issuer + Endpoints.consentPath))
          .header("Content-Type", "application/x-www-form-urlencoded")
          .header("Cookie", cookie)
          .POST(BodyPublishers.ofString("authorization=" + authorization + "&token=" + URLEncoder.encode(token, UTF_8) + "&decision=" + decision))
          .build();
    }

  }

  private static Page consentPage(String clientId) throws IOException, InterruptedException {
    documents.serve(clientId, document(clientId, "Agent", List.of(appRedirectUri.toString()), Map.of()), null);
    HttpResponse<String> page = send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());
    assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
    Map<String, String> fields = hiddenFields(page.body());
    return new Page(fields.get("authorization"), fields.get("token"), page.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0]);
  }

  private static void assertErrorPage(HttpResponse<String> response, String text) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
    assertThat(response.headers().firstValue("Location")).isEmpty();
    assertThat(response.body()).contains(text);
  }

  /// The consent page shows the port of a client id which has another than 443, as the server on another port of a host
  /// may be another party's
  @Test
  public void whenTheClientIdHasAnotherPortThenThePageShowsIt() throws Exception {
    String clientId = "https://untrusted.example.net:8443/client";
    documents.serve(clientId, document(clientId, "Ported", List.of(appRedirectUri.toString()), Map.of()), null);

    HttpResponse<String> page = send(HttpRequest.newBuilder(authorizeUri(clientId, appRedirectUri.toString())).GET().build());

    assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
    assertThat(page.body()).contains("<strong>untrusted.example.net:8443</strong>");
  }

  /// A redirect URI without a host, or which isn't a URI, is one the client hasn't registered, which is answered with an
  /// error page, also for a client whose host isn't trusted, before anything is made of it for the consent page
  @Test
  public void whenTheRedirectUriHasNoHostThenItIsAnErrorPage() throws Exception {
    String clientId = "https://untrusted.example.net/no-host";
    documents.serve(clientId, document(clientId, "No host", List.of(appRedirectUri.toString()), Map.of()), null);

    for (String redirectUri : List.of("myapp:/cb", "https://my_host.example.com/cb", "https://app.example.com/a b")) {
      HttpResponse<String> response = send(HttpRequest.newBuilder(authorizeUri(clientId, redirectUri)).GET().build());
      assertThat(response.statusCode()).as(redirectUri).isEqualTo(400);
      assertThat(response.headers().firstValue("Location")).as(redirectUri).isEmpty();
      assertThat(response.body()).as(redirectUri).contains("not registered");
    }
  }

  /// A client redirecting to its own host isn't warned of, as the host shown is where the code goes
  @Test
  public void whenTheClientRedirectsToItsOwnHostThenThePageDoesNotWarnOfIt() throws Exception {
    String clientId = "https://untrusted.example.net/own-host";
    documents.serve(clientId, document(clientId, "Own host", List.of("https://untrusted.example.net/callback"), Map.of()), null);

    HttpResponse<String> page = send(HttpRequest.newBuilder(authorizeUri(clientId, "https://untrusted.example.net/callback")).GET().build());

    assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
    assertThat(page.body()).doesNotContain("class=\"warning\"");
  }

  /// The user is told which resource the client gets access to as the user, as one click gives a client of any host the
  /// user's access tokens for it
  @Test
  public void whenTheClientAsksForAResourceThenThePageNamesIt() throws Exception {
    String token = json(send(HttpRequest.newBuilder(URI.create(issuer + "/token"))
        .header("Authorization", "Basic " + Base64.getEncoder().encodeToString((adminId + ":" + adminSecret).getBytes(UTF_8)))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(BodyPublishers.ofString("grant_type=client_credentials"))
        .build())).get("access_token").asString();
    HttpResponse<String> registered = send(HttpRequest.newBuilder(URI.create(issuer + "/clients"))
        .header("Authorization", "Bearer " + token)
        .header("Content-Type", "application/json")
        .POST(BodyPublishers.ofString("{\"client_id\": \"hr-api\", \"resource\": \"https://hr-api.example.com\"}"))
        .build());
    assertThat(registered.statusCode()).as(registered.body()).isEqualTo(201);
    String clientId = "https://untrusted.example.net/hr";
    documents.serve(clientId, document(clientId, "HR", List.of(appRedirectUri.toString()), Map.of()), null);

    HttpResponse<String> page = send(HttpRequest.newBuilder(URI.create(authorizeUri(clientId, appRedirectUri.toString()) + "&resource=" + URLEncoder.encode("https://hr-api.example.com", UTF_8))).GET().build());

    assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
    assertThat(page.body()).contains("be able to use <strong>https://hr-api.example.com</strong> as you");
  }

  /// A client redirecting to the user's own machine, which any program there may be, is warned of on the page, and the
  /// port of its loopback redirect URI may vary, as for any public client
  @Test
  public void whenTheClientRedirectsToTheLoopbackThenThePageWarnsOfIt() throws Exception {
    String clientId = "https://untrusted.example.net/desktop";
    documents.serve(clientId, document(clientId, "Desktop", List.of("http://127.0.0.1/callback"), Map.of()), null);

    HttpResponse<String> page = send(HttpRequest.newBuilder(authorizeUri(clientId, "http://127.0.0.1:51004/callback")).GET().build());

    assertThat(page.statusCode()).as(page.body()).isEqualTo(200);
    assertThat(page.body()).contains("class=\"warning\"").contains("program on this computer");
  }

  /// A document is refused on an error page, as the client can't be redirected to, and isn't cached
  @Test
  public void whenTheDocumentIsInvalidThenTheUserGetsAnErrorPage() throws Exception {
    String other = "https://trusted.example.com/other-id";
    assertRefused("https://trusted.example.com/mismatch", document(other, "Mismatch", List.of(appRedirectUri.toString()), Map.of()), "client_id must be the URL of the document");
    String secret = "https://trusted.example.com/secret";
    assertRefused(secret, document(secret, "Secret", List.of(appRedirectUri.toString()), Map.of("token_endpoint_auth_method", "client_secret_basic")), "token_endpoint_auth_method");
    String bidi = "https://trusted.example.com/bidi";
    assertRefused(bidi, document(bidi, "Trusted Corp\u202E", List.of(appRedirectUri.toString()), Map.of()), "format characters");
    String service = "https://trusted.example.com/service";
    assertRefused(service, document(service, "Service", List.of(appRedirectUri.toString()), Map.of("grant_types", List.of("client_credentials"))), "grant_types");
    String keysUri = "https://trusted.example.com/keys";
    assertRefused(keysUri, document(keysUri, "Keys", List.of(appRedirectUri.toString()), Map.of("token_endpoint_auth_method", "private_key_jwt", "jwks_uri", "https://trusted.example.com/jwks")), "jwks_uri");
    String notJson = "https://trusted.example.com/not-json";
    assertRefused(notJson, "<html></html>", "not JSON");
    String large = "https://trusted.example.com/large";
    assertRefused(large, document(large, "x".repeat(150), List.of(appRedirectUri.toString()), Map.of("padding", "x".repeat(6000))), "larger than");
  }

  @Test
  public void whenTheDocumentCannotBeFetchedThenTheUserGetsAnErrorPage() throws Exception {
    String missing = "https://trusted.example.com/missing";
    documents.serve(missing, 404, "{}", null);
    String unreachable = "https://unreachable.agents.example.com/client";

    for (String clientId : List.of(missing, unreachable)) {
      var page = browse(authorizeUri(clientId, appRedirectUri.toString())).page();
      assertThat(page.statusCode()).isEqualTo(400);
      assertThat(page.body()).contains("can't be fetched");
    }
  }

  /// A client of `private_key_jwt` with its public keys in the document authenticates with a client assertion, whose
  /// `iss` is the URL
  @Test
  public void whenAClientOfPrivateKeyJwtRedeemsThenItAuthenticatesWithTheKeysOfTheDocument() throws Exception {
    String clientId = "https://app.agents.example.com/client.json";
    RSAKey key = new RSAKeyGenerator(2048).keyID("document-key").generate();
    documents.serve(clientId, document(clientId, "Confidential", List.of(appRedirectUri.toString()), Map.of(
        "token_endpoint_auth_method", "private_key_jwt",
        "jwks", DataType.objectMapper.readTree(new JWKSet(key.toPublicJWK()).toString())
    )), null);
    upstream.signInAs(new UpstreamStub.User("confidential-user", "eve@example.com", "Eve"));
    String form = "grant_type=authorization_code&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8) + "&code_verifier=" + verifier;

    var withoutAssertion = publicToken(clientId, form + "&code=" + code(browse(authorizeUri(clientId, appRedirectUri.toString()))));
    var withAssertion = assertedToken(assertion(clientId, key), form + "&code=" + code(browse(authorizeUri(clientId, appRedirectUri.toString()))));

    assertThat(withoutAssertion.statusCode()).isEqualTo(401);
    assertThat(withAssertion.statusCode()).as(withAssertion.body()).isEqualTo(200);
  }

  /// A client id which is a URL whose document was never fetched is no client at the token endpoint
  @Test
  public void whenAnUnknownDocumentClientRedeemsThenItIsRefused() throws Exception {
    var response = publicToken("https://trusted.example.com/never-fetched", "grant_type=authorization_code&code=abc&redirect_uri=" + URLEncoder.encode(appRedirectUri.toString(), UTF_8) + "&code_verifier=" + verifier);
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(json(response).get("error").asString()).isEqualTo("invalid_client");
  }

  private static void assertRefused(String clientId, String document, String reason) throws IOException, InterruptedException {
    documents.serve(clientId, 200, document, null);
    var page = browse(authorizeUri(clientId, appRedirectUri.toString())).page();
    assertThat(page.statusCode()).as(clientId).isEqualTo(400);
    assertThat(page.body()).as(clientId).contains("is invalid").contains(reason);
  }

  /// A document of a public client, with the members given beside `client_id`, `client_name` and `redirect_uris`
  private static String document(String clientId, String name, List<String> redirectUris, Map<String, Object> members) {
    var document = new LinkedHashMap<String, Object>();
    document.put("client_id", clientId);
    if (name != null)
      document.put("client_name", name);
    document.put("redirect_uris", redirectUris);
    document.putAll(members);
    return DataType.objectMapper.writeValueAsString(document);
  }

  private static URI authorizeUri(String clientId, String redirectUri) {
    var parameters = new LinkedHashMap<String, String>();
    parameters.put("response_type", "code");
    parameters.put("client_id", clientId);
    parameters.put("redirect_uri", redirectUri);
    parameters.put("scope", "openid email profile");
    parameters.put("state", "a-state");
    parameters.put("nonce", "a-nonce");
    parameters.put("code_challenge", Secrets.hash(verifier));
    parameters.put("code_challenge_method", "S256");
    return URI.create(issuer + "/authorize?" + Form.encode(parameters));
  }

  private static String code(Landing landing) {
    assertThat(landing.location()).as(() -> landing.page().statusCode() + " " + landing.page().body()).isNotNull();
    Map<String, String> parameters = Form.parse(landing.location().getRawQuery().getBytes(UTF_8));
    assertThat(parameters).containsEntry("state", "a-state").containsKey("code");
    return parameters.get("code");
  }

  /// Answers the consent page as the user, in the browser of the cookies, and follows the redirects
  private static Landing answer(CookieJar cookies, String page, String decision) throws IOException, InterruptedException {
    HttpResponse<String> response = cookies.send(answerRequest(page, decision));
    // The cookie of the page is left to expire, so that the page can still be answered again, e.g. by a second click
    assertThat(response.headers().allValues("Set-Cookie")).noneSatisfy(cookie -> assertThat(cookie).startsWith(Endpoints.consentCookiePrefix));
    return follow(cookies, URI.create(issuer + Endpoints.consentPath), response);
  }

  /// The answer to the consent page, without cookies, which the browser adds
  private static HttpRequest answerRequest(String page, String decision) {
    Map<String, String> fields = hiddenFields(page);
    return HttpRequest.newBuilder(URI.create(issuer + Endpoints.consentPath))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(BodyPublishers.ofString("authorization=" + fields.get("authorization") + "&token=" + URLEncoder.encode(fields.get("token"), UTF_8) + "&decision=" + decision))
        .build();
  }

  private static Map<String, String> hiddenFields(String page) {
    var fields = new LinkedHashMap<String, String>();
    Matcher matcher = Pattern.compile("<input type=\"hidden\" name=\"([^\"]*)\" value=\"([^\"]*)\">").matcher(page);
    while (matcher.find())
      fields.put(matcher.group(1), matcher.group(2));
    return fields;
  }

  private static String assertion(String clientId, RSAKey key) throws JOSEException {
    var claims = new JWTClaimsSet.Builder()
        .issuer(clientId)
        .subject(clientId)
        .audience(issuer.toString())
        .jwtID(UUID.randomUUID().toString())
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 60_000))
        .build();
    var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
    jwt.sign(new RSASSASigner(key));
    return jwt.serialize();
  }

  private static HttpResponse<String> publicToken(String clientId, String form) throws IOException, InterruptedException {
    return send(HttpRequest.newBuilder(URI.create(issuer + "/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(BodyPublishers.ofString(form + "&client_id=" + URLEncoder.encode(clientId, UTF_8)))
        .build());
  }

  private static HttpResponse<String> assertedToken(String assertion, String form) throws IOException, InterruptedException {
    return send(HttpRequest.newBuilder(URI.create(issuer + "/token"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(BodyPublishers.ofString(form + "&client_assertion_type=" + URLEncoder.encode(ClientAssertions.Type, UTF_8) + "&client_assertion=" + URLEncoder.encode(assertion, UTF_8)))
        .build());
  }

  /// The documents, served by a stub of the HTTP client which fetches them, which knows no other URLs, and counts the
  /// fetches of each
  private static final class Documents implements com.github.thxmasj.backend.http.outbox.HttpClient {

    private final Map<String, com.github.thxmasj.backend.http.HttpResponse<byte[]>> responses = new ConcurrentHashMap<>();
    private final Map<String, Integer> fetches = new ConcurrentHashMap<>();

    void serve(String url, String document, String cacheControl) {
      serve(url, 200, document, cacheControl);
    }

    /// A document with the headers given beside `Content-Type`, as names and values
    void serveWithHeaders(String url, String body, String... headers) {
      var all = new java.util.ArrayList<String>(List.of("Content-Type", "application/json"));
      all.addAll(List.of(headers));
      responses.put(url, new com.github.thxmasj.backend.http.HttpResponse<>(200, "", Headers.of(all.toArray(String[]::new)), body.getBytes(UTF_8)));
    }

    void serve(String url, int status, String body, String cacheControl) {
      Headers headers = cacheControl != null ? Headers.of("Content-Type", "application/json", "Cache-Control", cacheControl) : Headers.of("Content-Type", "application/json");
      responses.put(url, new com.github.thxmasj.backend.http.HttpResponse<>(status, "", headers, body.getBytes(UTF_8)));
    }

    int fetches(String url) {
      return fetches.getOrDefault(url, 0);
    }

    @Override
    public Mono<com.github.thxmasj.backend.http.HttpResponse<byte[]>> exchange(com.github.thxmasj.backend.http.HttpRequest<byte[]> message, Duration maxWait) {
      String url = message.uri().toString();
      fetches.merge(url, 1, Integer::sum);
      var response = responses.get(url);
      return response != null ? Mono.just(response) : Mono.error(new ConnectException("Unknown host"));
    }

  }

  /// Where a browser ends up: redirected to the app, or shown a page
  private record Landing(URI location, HttpResponse<String> page) {}

  /// The cookies of the identity provider, sent as a browser sends them: only to the paths they are for
  private static final class CookieJar {

    private record Cookie(String value, String path) {}

    private final Map<String, Cookie> cookies = new LinkedHashMap<>();

    HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
      URI uri = request.uri();
      var builder = HttpRequest.newBuilder(request, (_, _) -> true);
      if (uri.getPort() == issuer.getPort()) {
        List<String> sent = cookies.entrySet().stream()
            .filter(e -> uri.getPath().equals(e.getValue().path()) || uri.getPath().startsWith(e.getValue().path() + "/"))
            .map(e -> e.getKey() + "=" + e.getValue().value())
            .toList();
        if (!sent.isEmpty())
          builder.header("Cookie", String.join("; ", sent));
      }
      HttpResponse<String> response = MetadataDocumentsTest.send(builder.build());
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
    return follow(cookies, uri, cookies.send(HttpRequest.newBuilder(uri).GET().build()));
  }

  private static Landing follow(CookieJar cookies, URI uri, HttpResponse<String> response) throws IOException, InterruptedException {
    for (int hops = 0; hops < 10; hops++) {
      if (response.statusCode() != 302)
        return new Landing(null, response);
      URI location = uri.resolve(response.headers().firstValue("Location").orElseThrow());
      if (location.getHost().equals(appRedirectUri.getHost()) || "127.0.0.1".equals(location.getHost()))
        return new Landing(location, null);
      uri = location;
      response = cookies.send(HttpRequest.newBuilder(uri).GET().build());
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
