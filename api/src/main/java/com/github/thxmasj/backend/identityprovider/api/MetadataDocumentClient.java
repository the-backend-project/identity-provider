package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.http.outbox.NettyHttpClient;
import com.github.thxmasj.backend.http.outbox.NettyHttpClientBuilder;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoop;
import io.netty.resolver.AbstractAddressResolver;
import io.netty.resolver.AddressResolver;
import io.netty.resolver.NameResolver;
import io.netty.resolver.dns.DnsAddressResolverGroup;
import io.netty.resolver.dns.DnsNameResolverBuilder;
import io.netty.resolver.dns.SingletonDnsServerAddressStreamProvider;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.Promise;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import reactor.core.publisher.Mono;

/// The HTTP client the Client ID Metadata Documents are fetched with, which a client id makes the identity provider
/// call, so it is kept from calling anything but a public web server, draft-ietf-oauth-client-id-metadata-document
/// section 8.6 (SSRF): it fetches `https` URLs only, refuses a host with an address which isn't public, e.g. of the
/// loopback, a private network, a link-local network such as that of cloud metadata services, or a multicast group,
/// follows no redirects, uses no proxy, waits 5 seconds at most for the whole response, its body included, and reads at
/// most [MetadataDocuments#MaxDocumentBytes] bytes.
///
/// It is a [NettyHttpClient], whose host names are resolved by Netty's asynchronous DNS resolver, with the name servers
/// of the system, so that a lookup holds no thread while it waits for a name server, also one that never answers. A
/// query is given up after 2 seconds, and each connection is closed once its document has come. The
/// resolver drops a host with an address which isn't public, before anything is sent to it, and the connection is made
/// to the addresses it checked, so a name server can't answer the check with a public address and the connection with a
/// private one (DNS rebinding).
final class MetadataDocumentClient implements HttpClient {

  private static final Duration timeout = Duration.ofSeconds(5);

  /// Whether `http` URLs of the loopback are fetched too, for tests only
  private final boolean loopback;
  private final NettyHttpClient client;

  /// A client of the public addresses only
  MetadataDocumentClient() {
    this(false, null);
  }

  /// @param loopback whether `http` URLs and addresses of the loopback are fetched too, which only a test may want
  MetadataDocumentClient(boolean loopback) {
    this(loopback, null);
  }

  /// @param loopback   whether `http` URLs and addresses of the loopback are fetched too, which only a test may want
  /// @param nameServer the name server host names are resolved by, which a test may make one that never answers, or
  ///                   `null` for those of the system
  MetadataDocumentClient(boolean loopback, InetSocketAddress nameServer) {
    this.loopback = loopback;
    this.client = new NettyHttpClient(new NettyHttpClientBuilder()
        .responseTimeout(timeout)
        .maxResponseBodySize(MetadataDocuments.MaxDocumentBytes)
        // HTTP/1.1 only, which a single small GET needs no more than, so that the TLS offered is the JDK's, as the
        // ciphers HTTP/2 allows would keep a server with only older ones of TLS 1.2 from serving its document
        .http11Only()
        .build()
        // The connection given up with the deadline, rather than at reactor-netty's default of 30 seconds
        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, (int) timeout.toMillis())
        // A connection closed once its document has come, rather than kept for the next request, as a document is
        // fetched again only once it has expired, and the hosts are any that client ids name, each of which would keep
        // an idle connection open for as long as its server lets it, in a pool that never closes them
        .keepAlive(false)
        // reactor-netty follows no redirects and uses no proxy unless told to: a proxy, e.g. of https.proxyHost, would
        // resolve the host again itself, past the check of its addresses
        .followRedirect(false)
        .noProxy()
        .resolver(spec -> spec
            // As the JDK's resolver does, rather than for as long as the name server of a host says, which any client id
            // may name, so that the cache of the hosts doesn't grow without bound
            .cacheMaxTimeToLive(Duration.ofSeconds(30))
            // A query given up soon, so that the queries to name servers that never answer, of any hosts that client
            // ids name, are in flight only briefly, as each holds an id of the resolver's while it is. The queries of a
            // host, of A and AAAA, again at the next name server, and of CNAMEs the name server didn't follow, are
            // fewer than reactor-netty's default of 16, but enough for those. The hosts of documents are names of the
            // public internet, which no search domain completes.
            .queryTimeout(Duration.ofSeconds(2))
            .maxQueriesPerResolve(8)
            .searchDomains(List.of())
            .dnsAddressResolverGroupProvider(dns -> new PublicAddresses(
                nameServer == null ? dns : dns.nameServerProvider(new SingletonDnsServerAddressStreamProvider(nameServer)),
                loopback
            ))));
  }

  @Override
  public Mono<HttpResponse<byte[]>> exchange(HttpRequest<byte[]> message, Duration maxWait) {
    URI uri = message.uri();
    Duration wait = maxWait != null && maxWait.compareTo(timeout) < 0 ? maxWait : timeout;
    if (!"https".equals(uri.getScheme()) && !(loopback && "http".equals(uri.getScheme())))
      return Mono.error(() -> refused(uri, "it is not an https URL"));
    // The deadline is of the whole response, the lookup included, as reactor-netty's response timeout is of the time
    // between reads only, so that a server sending its body slowly can't hold the request: the request is cancelled,
    // and its connection closed, when it passes.
    return client.exchange(message, wait)
        .onErrorMap(ResponseTooLargeException.class, _ -> refused(uri, "it is larger than " + MetadataDocuments.MaxDocumentBytes + " bytes"))
        .onErrorMap(failure -> cause(failure, UnknownHostException.class) != null, _ -> refused(uri, "its host is unknown"))
        .onErrorMap(failure -> cause(failure, NotPublic.class) != null, failure -> refused(uri, cause(failure, NotPublic.class).getMessage()))
        .timeout(wait, Mono.error(() -> refused(uri, "it didn't arrive within " + wait.toMillis() + " ms")));
  }

  private static <T extends Throwable> T cause(Throwable failure, Class<T> type) {
    for (Throwable t = failure; t != null; t = t.getCause())
      if (type.isInstance(t))
        return type.cast(t);
    return null;
  }

  /// The lookups of Netty's asynchronous DNS resolver, with the addresses checked to be public
  private static final class PublicAddresses extends DnsAddressResolverGroup {

    private final boolean loopback;

    PublicAddresses(DnsNameResolverBuilder dns, boolean loopback) {
      super(dns);
      this.loopback = loopback;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newAddressResolver(EventLoop eventLoop, NameResolver<InetAddress> resolver) {
      return new PublicAddressResolver(eventLoop, resolver, loopback);
    }

  }

  /// Resolves a host to its addresses, and fails if any of them isn't public. An address given as it is, e.g. a URL with
  /// an IP address as its host, is checked too, rather than taken as resolved, which would connect to it unchecked.
  private static final class PublicAddressResolver extends AbstractAddressResolver<InetSocketAddress> {

    private final NameResolver<InetAddress> resolver;
    private final boolean loopback;

    PublicAddressResolver(EventExecutor executor, NameResolver<InetAddress> resolver, boolean loopback) {
      super(executor, InetSocketAddress.class);
      this.resolver = resolver;
      this.loopback = loopback;
    }

    @Override
    protected boolean doIsResolved(InetSocketAddress address) {
      return false;
    }

    @Override
    protected void doResolve(InetSocketAddress unresolved, Promise<InetSocketAddress> promise) {
      Promise<List<InetSocketAddress>> all = executor().newPromise();
      all.addListener(_ -> {
        if (all.isSuccess())
          promise.setSuccess(all.getNow().getFirst());
        else
          promise.setFailure(all.cause());
      });
      doResolveAll(unresolved, all);
    }

    @Override
    protected void doResolveAll(InetSocketAddress unresolved, Promise<List<InetSocketAddress>> promise) {
      if (!unresolved.isUnresolved()) {
        checked(List.of(unresolved.getAddress()), unresolved.getPort(), promise);
        return;
      }
      Future<List<InetAddress>> lookup = resolver.resolveAll(unresolved.getHostString());
      lookup.addListener(_ -> {
        if (lookup.isSuccess())
          checked(lookup.getNow(), unresolved.getPort(), promise);
        else
          promise.setFailure(lookup.cause());
      });
    }

    private void checked(List<InetAddress> addresses, int port, Promise<List<InetSocketAddress>> promise) {
      for (InetAddress address : addresses)
        if (!isPublic(address) && !(loopback && address.isLoopbackAddress())) {
          promise.setFailure(new NotPublic(address));
          return;
        }
      promise.setSuccess(addresses.stream().map(address -> new InetSocketAddress(address, port)).toList());
    }

    @Override
    public void close() {
      resolver.close();
    }

  }

  /// A host with an address which isn't public
  private static final class NotPublic extends ConnectException {

    NotPublic(InetAddress address) {
      super("its host has an address which isn't public, " + address.getHostAddress());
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
