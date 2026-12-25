package com.github.thxmasj.backend.identityprovider.api;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.identityprovider.Authorizations;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/// The HTTP client the Client ID Metadata Documents are fetched with, and the policy of the hosts of their client ids
public class MetadataDocumentClientTest {

  private static HttpServer server;
  private static String base;

  @BeforeAll
  public static void setUp() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/client.json", exchange -> {
      byte[] body = "{\"client_id\": \"x\"}".getBytes(UTF_8);
      exchange.getResponseHeaders().add("Cache-Control", "max-age=60");
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    server.createContext("/redirect", exchange -> {
      exchange.getResponseHeaders().add("Location", base + "/client.json");
      exchange.sendResponseHeaders(302, -1);
      exchange.close();
    });
    server.createContext("/large", exchange -> {
      byte[] body = "x".repeat(MetadataDocuments.MaxDocumentBytes + 1).getBytes(UTF_8);
      // Chunked, without a Content-Length, so that the client must count the bytes it reads
      exchange.sendResponseHeaders(200, 0);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    server.createContext("/slow", exchange -> {
      // The headers at once, and the body one byte at a time, too slowly to ever end within the deadline
      exchange.sendResponseHeaders(200, 0);
      try (var body = exchange.getResponseBody()) {
        for (int i = 0; i < 20; i++) {
          body.write('x');
          body.flush();
          Thread.sleep(500);
        }
      } catch (IOException | InterruptedException e) {
        // The client gave up, as it should
      }
      exchange.close();
    });
    // A slow response doesn't hold up the others
    server.setExecutor(Executors.newCachedThreadPool());
    server.start();
    base = "http://127.0.0.1:" + server.getAddress().getPort();
  }

  @AfterAll
  public static void tearDown() {
    server.stop(0);
  }

  @Test
  public void whenTheDocumentIsFetchedThenItsBodyAndHeadersAreGiven() {
    HttpResponse<byte[]> response = fetch(new MetadataDocumentClient(true), base + "/client.json");

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(new String(response.body(), UTF_8)).isEqualTo("{\"client_id\": \"x\"}");
    assertThat(response.headers().firstValue("Cache-Control")).hasValue("max-age=60");
  }

  /// The loopback, as any address which isn't public, is refused before anything is sent, and so is plain http
  @Test
  public void whenTheHostIsNotPublicThenTheDocumentIsNotFetched() {
    assertThatThrownBy(() -> fetch(new MetadataDocumentClient(), base + "/client.json")).hasRootCauseInstanceOf(ConnectException.class).hasMessageContaining("https");
    assertThatThrownBy(() -> fetch(new MetadataDocumentClient(), "https://127.0.0.1:" + server.getAddress().getPort() + "/client.json")).hasRootCauseInstanceOf(ConnectException.class).hasMessageContaining("isn't public");
    assertThatThrownBy(() -> fetch(new MetadataDocumentClient(), "https://localhost/client.json")).hasMessageContaining("isn't public");
  }

  @Test
  public void whenTheServerRedirectsThenTheRedirectIsNotFollowed() {
    HttpResponse<byte[]> response = fetch(new MetadataDocumentClient(true), base + "/redirect");
    assertThat(response.statusCode()).isEqualTo(302);
  }

  @Test
  public void whenTheDocumentIsTooLargeThenItIsNotRead() {
    assertThatThrownBy(() -> fetch(new MetadataDocumentClient(true), base + "/large")).hasMessageContaining("larger than");
  }

  /// The deadline is of the whole response, so a server that sends its headers at once and its body slowly can't hold
  /// the request, and a shorter wait of the caller is kept
  @Test
  public void whenTheBodyIsSentSlowlyThenTheRequestIsCancelledAtTheDeadline() {
    long start = System.nanoTime();

    assertThatThrownBy(() -> new MetadataDocumentClient(true).exchange(new HttpRequest<>(HttpRequest.Method.GET, URI.create(base + "/slow"), Headers.of(), null), Duration.ofSeconds(1)).block())
        .hasMessageContaining("didn't arrive within 1000 ms");

    assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(4));
  }

  /// Hosts are resolved on a pool of their own, so a name server that never answers holds only its threads: the deadline
  /// gives up waiting for the lookup, and a fetch that finds the pool and its queue full is refused at once, while the
  /// hosts listed as trusted, on a pool of theirs, are still resolved, though not those trusted by `*.` and a domain
  @Test
  public void whenTheNameServerDoesNotAnswerThenTheLookupsHoldOnlyTheirOwnThreads() throws Exception {
    var answer = new CountDownLatch(1);
    var client = new MetadataDocumentClient(true, host -> {
      if (host.equals("127.0.0.1"))
        return new InetAddress[] {InetAddress.getLoopbackAddress()};
      try {
        answer.await();
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      throw new UnknownHostException(host);
    }, new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of("127.0.0.1:" + server.getAddress().getPort(), "*.wild.example.com")), 1, 1);
    try {
      var first = client.exchange(new HttpRequest<>(HttpRequest.Method.GET, URI.create("https://slow.example.com/a"), Headers.of(), null), Duration.ofMillis(500)).toFuture();
      var second = client.exchange(new HttpRequest<>(HttpRequest.Method.GET, URI.create("https://slow.example.com/b"), Headers.of(), null), Duration.ofSeconds(5)).toFuture();
      long start = System.nanoTime();

      assertThatThrownBy(() -> fetch(client, "https://slow.example.com/c")).hasMessageContaining("too many documents are being fetched");
      assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(1));
      assertThatThrownBy(first::get).hasMessageContaining("didn't arrive within 500 ms");
      // The hosts listed as trusted are resolved on a pool of their own, which the others can't fill
      assertThat(fetch(client, base + "/client.json").statusCode()).isEqualTo(200);
      // but not those trusted by *. and a domain, below which anyone may name any number of hosts to fill it with
      assertThatThrownBy(() -> fetch(client, "https://made-up.wild.example.com/c")).hasMessageContaining("too many documents are being fetched");
      second.cancel(true);
    } finally {
      answer.countDown();
    }
  }

  @Test
  public void whenTheAddressIsOfAPrivateOrReservedNetworkThenItIsNotPublic() throws Exception {
    for (String address : List.of(
        "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.1.1", "192.0.2.1",
        "198.18.0.1", "203.0.113.5", "224.0.0.1", "255.255.255.255",
        "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "2001:db8::1", "ff02::1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe",
        "2002:0a00:0001::1",
        // A local-use NAT64 prefix, Teredo, benchmarking, documentation, and others outside global unicast
        "64:ff9b:1::a9fe:a9fe", "2001::a9fe:a9fe", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1", "3fff::1",
        "100::1", "5f00::1", "4000::1"
    ))
      assertThat(MetadataDocumentClient.isPublic(InetAddress.getByName(address))).as(address).isFalse();
    for (String address : List.of("93.184.215.14", "8.8.8.8", "2606:4700::6810:84e5", "::ffff:8.8.8.8", "64:ff9b::808:808"))
      assertThat(MetadataDocumentClient.isPublic(InetAddress.getByName(address))).as(address).isTrue();
  }

  /// The trusted hosts are hosts, or `*.` and a domain for the hosts below it, but not the domain itself
  @Test
  public void whenTheHostIsTrustedThenItsClientsAreTrustedAndOthersAsTheModeSays() {
    var any = new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of("agent.example.com", "*.example.org"));
    var trusted = new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Trusted, List.of("agent.example.com", "*.example.org"));

    assertThat(any.trust("https://agent.example.com/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://AGENT.example.com/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://agent.example.com:443/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://a.b.example.org/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://example.org/client.json")).isEqualTo(Authorizations.ConsentRequired);
    assertThat(any.trust("https://evil-agent.example.com/client.json")).isEqualTo(Authorizations.ConsentRequired);
    assertThat(trusted.trust("https://evil-agent.example.com/client.json")).isEqualTo(Authorizations.NotAllowed);
    assertThat(trusted.trust("https://agent.example.com.evil.net/client.json")).isEqualTo(Authorizations.NotAllowed);
  }

  /// Only a trusted host listed as it is, with its port, is listed, not those below a domain trusted by `*.`, though they
  /// are trusted
  @Test
  public void whenTheHostIsTrustedByADomainThenItIsNotListed() {
    var policy = new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of("agent.example.com", "dev.example.com:8443", "*.example.org"));

    assertThat(policy.isTrustedHostListed("https://agent.example.com/client.json")).isTrue();
    assertThat(policy.isTrustedHostListed("https://dev.example.com:8443/client.json")).isTrue();
    assertThat(policy.isTrustedHostListed("https://dev.example.com/client.json")).isFalse();
    assertThat(policy.isTrustedHostListed("https://a.example.org/client.json")).isFalse();
    assertThat(policy.trust("https://a.example.org/client.json")).isEqualTo(Authorizations.Trusted);
  }

  /// A trusted host is trusted on port 443 only, unless it is listed with another port, as the server on another port of
  /// a host may be another party's
  @Test
  public void whenTheClientIdHasAnotherPortThenItsHostIsTrustedOnlyWithThatPort() {
    var any = new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of("agent.example.com", "dev.example.com:8443", "*.example.org:9443"));

    assertThat(any.trust("https://agent.example.com:8443/client.json")).isEqualTo(Authorizations.ConsentRequired);
    assertThat(any.trust("https://dev.example.com:8443/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://dev.example.com/client.json")).isEqualTo(Authorizations.ConsentRequired);
    assertThat(any.trust("https://a.example.org:9443/client.json")).isEqualTo(Authorizations.Trusted);
    assertThat(any.trust("https://a.example.org/client.json")).isEqualTo(Authorizations.ConsentRequired);
    for (String host : List.of("agent.example.com:", "agent.example.com:0", "agent.example.com:65536", "agent.example.com:08443", "agent.example.com:x"))
      assertThat(MetadataDocumentPolicy.isValidHost(host)).as(host).isFalse();
  }

  /// A client id of a document is an https URL with a path, without a query, fragment, user info or dot segments
  @Test
  public void whenTheClientIdIsNotTheUrlOfADocumentThenItIsNotAccepted() {
    var policy = new MetadataDocumentPolicy(MetadataDocumentPolicy.Mode.Any, List.of());
    assertThat(policy.accepts("https://agent.example.com/client.json")).isTrue();
    assertThat(policy.accepts("https://agent.example.com:8443/oauth/client")).isTrue();
    for (String clientId : List.of(
        "http://agent.example.com/client.json", "https://agent.example.com", "https://agent.example.com/",
        "https://agent.example.com/client.json?x=1", "https://agent.example.com/client.json#x",
        "https://user@agent.example.com/client.json", "https://agent.example.com/a/../client.json",
        "https://agent.example.com/./client.json", "https://agent.example.com/a/%2e%2e/client.json", "orders"
    ))
      assertThat(policy.accepts(clientId)).as(clientId).isFalse();
    assertThat(MetadataDocumentPolicy.Disabled.accepts("https://agent.example.com/client.json")).isFalse();
  }

  private static HttpResponse<byte[]> fetch(MetadataDocumentClient client, String url) {
    return client.exchange(new HttpRequest<>(HttpRequest.Method.GET, URI.create(url), Headers.of("Accept", "application/json"), null), Duration.ofSeconds(5)).block();
  }

}
