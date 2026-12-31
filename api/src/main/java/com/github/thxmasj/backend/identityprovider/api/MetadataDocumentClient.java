package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import java.io.ByteArrayOutputStream;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpResponse.BodySubscriber;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Flow;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import reactor.core.publisher.Mono;

/// The HTTP client the Client ID Metadata Documents are fetched with, which a client id makes the identity provider
/// call, so it is kept from calling anything but a public web server, draft-ietf-oauth-client-id-metadata-document
/// section 8.6 (SSRF): it fetches `https` URLs only, refuses a host with an address which isn't public, e.g. of the
/// loopback, a private network, a link-local network such as that of cloud metadata services, or a multicast group,
/// follows no redirects, waits 5 seconds at most for the whole response, its body included, and reads at most
/// [MetadataDocuments#MaxDocumentBytes] bytes.
///
/// The host is resolved on a small pool of threads of its own, with a short queue, so that hosts whose name servers
/// are slow or never answer can't hold the threads the rest of the identity provider, e.g. the database driver, blocks
/// on: a lookup can't be interrupted, so the deadline of a fetch only gives up waiting for it, and a fetch that finds
/// the pool and its queue full is refused at once, as unavailable. The hosts the [MetadataDocumentPolicy] lists as
/// trusted are resolved on a pool of their own, so that anyone filling the pool of the others, e.g. with client ids of
/// a domain whose name server never answers, can't keep their clients from signing users in. The hosts trusted by `*.`
/// and a domain are resolved on the pool of the others, as anyone may name any number of hosts below the domain, which
/// no cache has, and so fill a pool with them: their clients can be kept from fetching their documents as the others
/// can.
///
/// The host is resolved to check its addresses before the request is sent, and again by the request, so a name server
/// answering with a public address first and a private one next could still have it call its own network (see Gaps in
/// the docs).
final class MetadataDocumentClient implements HttpClient {

  private static final Duration timeout = Duration.ofSeconds(5);
  private static final int lookupThreads = 4;
  private static final int lookupQueue = 16;

  /// Resolves a host to its addresses, blocking, as [InetAddress#getAllByName(String)]
  interface Resolver {
    InetAddress[] resolve(String host) throws UnknownHostException;
  }

  private final java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
      .connectTimeout(timeout)
      .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
      // Never through a proxy, e.g. of https.proxyHost, which would resolve the host again itself, past the check of
      // its addresses
      .proxy(java.net.http.HttpClient.Builder.NO_PROXY)
      .build();
  /// Whether `http` URLs of the loopback are fetched too, for tests only
  private final boolean loopback;
  private final Resolver resolver;
  private final MetadataDocumentPolicy policy;
  /// The lookups of the hosts which aren't listed as trusted, those trusted by `*.` and a domain included
  private final ExecutorService lookups;
  /// The lookups of the hosts listed as trusted, which the others can't fill
  private final ExecutorService trustedLookups;

  /// A client which trusts no host, e.g. of an inbox that isn't served
  MetadataDocumentClient() {
    this(MetadataDocumentPolicy.Disabled);
  }

  /// @param policy the policy whose trusted hosts, as listed, are resolved on a pool of their own
  MetadataDocumentClient(MetadataDocumentPolicy policy) {
    this(false, InetAddress::getAllByName, policy, lookupThreads, lookupQueue);
  }

  /// @param loopback whether `http` URLs of the loopback are fetched too, which only a test may want
  MetadataDocumentClient(boolean loopback) {
    this(loopback, InetAddress::getAllByName, MetadataDocumentPolicy.Disabled, lookupThreads, lookupQueue);
  }

  /// @param resolver the resolver of the hosts, which a test may make slow
  /// @param policy   the policy whose trusted hosts, as listed, are resolved on a pool of their own
  /// @param threads  the threads hosts are resolved on at the same time, in each pool
  /// @param queue    the lookups which may wait for a thread, in each pool, beyond which a fetch is refused
  MetadataDocumentClient(boolean loopback, Resolver resolver, MetadataDocumentPolicy policy, int threads, int queue) {
    this.loopback = loopback;
    this.resolver = resolver;
    this.policy = policy;
    this.lookups = lookups("metadata-document-lookup-", threads, queue);
    this.trustedLookups = lookups("metadata-document-trusted-lookup-", threads, queue);
  }

  private static ExecutorService lookups(String name, int threads, int queue) {
    return new ThreadPoolExecutor(
        threads, threads, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(queue),
        Thread.ofPlatform().daemon().name(name, 0).factory(),
        new ThreadPoolExecutor.AbortPolicy()
    );
  }

  @Override
  public Mono<HttpResponse<byte[]>> exchange(HttpRequest<byte[]> message, Duration maxWait) {
    URI uri = message.uri();
    Duration wait = maxWait != null && maxWait.compareTo(timeout) < 0 ? maxWait : timeout;
    // The host is resolved blocking, on the threads of the lookups only. The response is read without blocking, and the
    // deadline is of the whole response, the lookup included, so that neither a slow name server nor a server sending
    // its body slowly can hold the request: the request is cancelled when it passes.
    return Mono.fromFuture(() -> CompletableFuture.supplyAsync(() -> {
          try {
            return request(message);
          } catch (ConnectException e) {
            throw new CompletionException(e);
          }
        }, policy.isTrustedHostListed(uri.toString()) ? trustedLookups : lookups))
        .onErrorMap(RejectedExecutionException.class, _ -> refused(uri, "too many documents are being fetched"))
        .flatMap(request -> Mono.fromFuture(() -> client.sendAsync(request, info -> new LimitedBody(uri, info.headers().firstValueAsLong("Content-Length").orElse(-1)))))
        .timeout(wait, Mono.error(() -> refused(uri, "it didn't arrive within " + wait.toMillis() + " ms")))
        .map(MetadataDocumentClient::response);
  }

  /// The request of a document whose URL is `https`, and whose host has public addresses only
  private java.net.http.HttpRequest request(HttpRequest<byte[]> message) throws ConnectException {
    URI uri = message.uri();
    boolean http = loopback && "http".equals(uri.getScheme());
    if (!"https".equals(uri.getScheme()) && !http)
      throw refused(uri, "it is not an https URL");
    InetAddress[] addresses;
    try {
      addresses = resolver.resolve(uri.getHost());
    } catch (UnknownHostException e) {
      throw refused(uri, "its host is unknown");
    }
    for (InetAddress address : addresses)
      if (!isPublic(address) && !(loopback && address.isLoopbackAddress()))
        throw refused(uri, "its host has an address which isn't public, " + address.getHostAddress());
    var request = java.net.http.HttpRequest.newBuilder(uri).timeout(timeout).GET();
    message.headers().forEach(request::header);
    return request.build();
  }

  private static HttpResponse<byte[]> response(java.net.http.HttpResponse<byte[]> response) {
    var headers = new ArrayList<Map.Entry<String, String>>();
    response.headers().map().forEach((name, values) -> {
      // HTTP/2 pseudo-headers, e.g. :status, are not headers
      if (!name.startsWith(":"))
        values.forEach(value -> headers.add(Map.entry(name, value)));
    });
    return new HttpResponse<>(response.statusCode(), "", Headers.ofResponseEntries(headers), response.body());
  }

  /// The body of a document, which is refused, and its response cancelled, as soon as it is larger than
  /// [MetadataDocuments#MaxDocumentBytes], by its `Content-Length` or by the bytes received
  private static final class LimitedBody implements BodySubscriber<byte[]> {

    private final URI uri;
    private final long contentLength;
    private final CompletableFuture<byte[]> body = new CompletableFuture<>();
    private final ByteArrayOutputStream received = new ByteArrayOutputStream();
    private Flow.Subscription subscription;

    /// @param contentLength the `Content-Length` of the response, or -1 if it has none
    LimitedBody(URI uri, long contentLength) {
      this.uri = uri;
      this.contentLength = contentLength;
    }

    @Override
    public void onSubscribe(Flow.Subscription subscription) {
      this.subscription = subscription;
      if (contentLength > MetadataDocuments.MaxDocumentBytes)
        tooLarge();
      else
        subscription.request(Long.MAX_VALUE);
    }

    @Override
    public void onNext(List<ByteBuffer> buffers) {
      if (body.isDone())
        return;
      for (ByteBuffer buffer : buffers) {
        if (received.size() + buffer.remaining() > MetadataDocuments.MaxDocumentBytes) {
          tooLarge();
          return;
        }
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        received.writeBytes(bytes);
      }
    }

    @Override
    public void onError(Throwable throwable) {
      body.completeExceptionally(throwable);
    }

    @Override
    public void onComplete() {
      body.complete(received.toByteArray());
    }

    @Override
    public CompletionStage<byte[]> getBody() {
      return body;
    }

    private void tooLarge() {
      subscription.cancel();
      body.completeExceptionally(refused(uri, "it is larger than " + MetadataDocuments.MaxDocumentBytes + " bytes"));
    }

  }

  /// The refusal to fetch a document, which isn't sent, with the reason, which is logged, as the event of a document
  /// which couldn't be fetched has none
  private static ConnectException refused(URI uri, String reason) {
    System.err.println("The metadata document " + uri + " is not fetched, as " + reason);
    return new ConnectException("The metadata document is not fetched, as " + reason);
  }

  /// Whether the address is one of the public internet: not the unspecified address, the loopback, a link-local,
  /// private, shared (carrier-grade NAT), multicast, benchmarking, documentation or reserved IPv4 address, nor one of
  /// these embedded in an IPv4-mapped, well-known NAT64 or 6to4 address. Of the other IPv6 addresses only global unicast
  /// addresses (2000::/3) are, without the blocks of the IETF's protocols (2001::/23), e.g. Teredo, which embeds an IPv4
  /// address, and the documentation blocks, so that e.g. a local-use NAT64 prefix (64:ff9b:1::/48) isn't.
  static boolean isPublic(InetAddress address) {
    if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
        || address.isSiteLocalAddress() || address.isMulticastAddress())
      return false;
    byte[] bytes = address.getAddress();
    if (address instanceof Inet4Address)
      return isPublicIpv4(bytes);
    if (!(address instanceof Inet6Address))
      return false;
    int first = bytes[0] & 0xff;
    int second = bytes[1] & 0xff;
    int third = bytes[2] & 0xff;
    // ::/96 and ::ffff:0:0/96, IPv4-compatible and IPv4-mapped, and 64:ff9b::/96, NAT64, with the IPv4 address last
    if (isZero(bytes, 0, 10) && (isZero(bytes, 10, 12) || (bytes[10] & 0xff) == 0xff && (bytes[11] & 0xff) == 0xff)
        || first == 0x00 && second == 0x64 && (bytes[2] & 0xff) == 0xff && (bytes[3] & 0xff) == 0x9b && isZero(bytes, 4, 12))
      return isPublicIpv4(new byte[] {bytes[12], bytes[13], bytes[14], bytes[15]});
    // 2002::/16, 6to4, with the IPv4 address next
    if (first == 0x20 && second == 0x02)
      return isPublicIpv4(new byte[] {bytes[2], bytes[3], bytes[4], bytes[5]});
    // 2000::/3, global unicast, the only other public addresses
    if ((first & 0xe0) != 0x20)
      return false;
    // 2001::/23, the IETF's protocols, e.g. Teredo (2001::/32) and benchmarking, and 2001:db8::/32, documentation
    if (first == 0x20 && second == 0x01 && (third & 0xfe) == 0x00
        || first == 0x20 && second == 0x01 && third == 0x0d && (bytes[3] & 0xff) == 0xb8)
      return false;
    // 3fff::/20, documentation, RFC 9637
    return !(first == 0x3f && second == 0xff && (third & 0xf0) == 0x00);
  }

  private static boolean isPublicIpv4(byte[] bytes) {
    int a = bytes[0] & 0xff;
    int b = bytes[1] & 0xff;
    int c = bytes[2] & 0xff;
    return !(a == 0
        || a == 10
        || a == 127
        || a == 100 && (b & 0xc0) == 64
        || a == 169 && b == 254
        || a == 172 && (b & 0xf0) == 16
        || a == 192 && b == 0 && (c == 0 || c == 2)
        || a == 192 && b == 168
        || a == 198 && (b & 0xfe) == 18
        || a == 198 && b == 51 && c == 100
        || a == 203 && b == 0 && c == 113
        || a >= 224);
  }

  private static boolean isZero(byte[] bytes, int from, int to) {
    for (int i = from; i < to; i++)
      if (bytes[i] != 0)
        return false;
    return true;
  }

}
