package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Map;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/// The HTTP client the Client ID Metadata Documents are fetched with, which a client id makes the identity provider
/// call, so it is kept from calling anything but a public web server, draft-ietf-oauth-client-id-metadata-document
/// section 8.6 (SSRF): it fetches `https` URLs only, refuses a host with an address which isn't public, e.g. of the
/// loopback, a private network, a link-local network such as that of cloud metadata services, or a multicast group,
/// follows no redirects, waits 5 seconds at most, and reads at most [MetadataDocuments#MaxDocumentBytes] bytes.
///
/// The host is resolved to check its addresses before the request is sent, and again by the request, so a name server
/// answering with a public address first and a private one next could still have it call its own network (see Gaps in
/// the docs).
final class MetadataDocumentClient implements HttpClient {

  private static final Duration timeout = Duration.ofSeconds(5);

  private final java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
      .connectTimeout(timeout)
      .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
      .build();
  /// Whether `http` URLs of the loopback are fetched too, for tests only
  private final boolean loopback;

  MetadataDocumentClient() {
    this(false);
  }

  /// @param loopback whether `http` URLs of the loopback are fetched too, which only a test may want
  MetadataDocumentClient(boolean loopback) {
    this.loopback = loopback;
  }

  @Override
  public Mono<HttpResponse<byte[]>> exchange(HttpRequest<byte[]> message, Duration maxWait) {
    // The host is resolved and the body read blocking, off the threads of the event loop
    return Mono.fromCallable(() -> send(message)).subscribeOn(Schedulers.boundedElastic());
  }

  private HttpResponse<byte[]> send(HttpRequest<byte[]> message) throws IOException, InterruptedException {
    URI uri = message.uri();
    boolean http = loopback && "http".equals(uri.getScheme());
    if (!"https".equals(uri.getScheme()) && !http)
      throw refused(uri, "it is not an https URL");
    InetAddress[] addresses;
    try {
      addresses = InetAddress.getAllByName(uri.getHost());
    } catch (UnknownHostException e) {
      throw refused(uri, "its host is unknown");
    }
    for (InetAddress address : addresses)
      if (!isPublic(address) && !(loopback && address.isLoopbackAddress()))
        throw refused(uri, "its host has an address which isn't public, " + address.getHostAddress());
    var request = java.net.http.HttpRequest.newBuilder(uri).timeout(timeout).GET();
    message.headers().forEach(request::header);
    java.net.http.HttpResponse<InputStream> response = client.send(request.build(), BodyHandlers.ofInputStream());
    byte[] body;
    try (InputStream in = response.body()) {
      if (response.headers().firstValueAsLong("Content-Length").orElse(0) > MetadataDocuments.MaxDocumentBytes)
        throw refused(uri, "it is larger than " + MetadataDocuments.MaxDocumentBytes + " bytes");
      body = in.readNBytes(MetadataDocuments.MaxDocumentBytes + 1);
    }
    if (body.length > MetadataDocuments.MaxDocumentBytes)
      throw refused(uri, "it is larger than " + MetadataDocuments.MaxDocumentBytes + " bytes");
    var headers = new ArrayList<Map.Entry<String, String>>();
    response.headers().map().forEach((name, values) -> {
      // HTTP/2 pseudo-headers, e.g. :status, are not headers
      if (!name.startsWith(":"))
        values.forEach(value -> headers.add(Map.entry(name, value)));
    });
    return new HttpResponse<>(response.statusCode(), "", Headers.ofResponseEntries(headers), body);
  }

  /// The refusal to fetch a document, which isn't sent, with the reason, which is logged, as the event of a document
  /// which couldn't be fetched has none
  private static ConnectException refused(URI uri, String reason) {
    System.err.println("The metadata document " + uri + " is not fetched, as " + reason);
    return new ConnectException("The metadata document is not fetched, as " + reason);
  }

  /// Whether the address is one of the public internet: not the unspecified address, the loopback, a link-local,
  /// private, shared (carrier-grade NAT), unique local, multicast, benchmarking, documentation or reserved address, nor
  /// one of these embedded in an IPv6 address, as of IPv4-mapped, NAT64 or 6to4 addresses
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
    // fc00::/7, unique local addresses
    if ((first & 0xfe) == 0xfc)
      return false;
    // 2001:db8::/32, documentation
    if (first == 0x20 && second == 0x01 && (bytes[2] & 0xff) == 0x0d && (bytes[3] & 0xff) == 0xb8)
      return false;
    // ::/96 and ::ffff:0:0/96, IPv4-compatible and IPv4-mapped, and 64:ff9b::/96, NAT64, with the IPv4 address last
    if (isZero(bytes, 0, 10) && (isZero(bytes, 10, 12) || (bytes[10] & 0xff) == 0xff && (bytes[11] & 0xff) == 0xff)
        || first == 0x00 && second == 0x64 && (bytes[2] & 0xff) == 0xff && (bytes[3] & 0xff) == 0x9b && isZero(bytes, 4, 12))
      return isPublicIpv4(new byte[] {bytes[12], bytes[13], bytes[14], bytes[15]});
    // 2002::/16, 6to4, with the IPv4 address next
    if (first == 0x20 && second == 0x02)
      return isPublicIpv4(new byte[] {bytes[2], bytes[3], bytes[4], bytes[5]});
    return true;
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
