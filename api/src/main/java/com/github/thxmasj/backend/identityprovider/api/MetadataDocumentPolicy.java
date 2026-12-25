package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.identityprovider.Authorizations;
import com.github.thxmasj.backend.identityprovider.Clients;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/// Which clients identified by Client ID Metadata Documents the identity provider accepts, by the host of their client
/// ids, as `CLIENT_ID_METADATA_DOCUMENTS` and `CLIENT_ID_METADATA_HOSTS` configure it. Anyone can publish a document, so
/// a client id only claims who the client is, and the host of the URL is all that tells it: the clients of the trusted
/// hosts sign users in without asking them, and with [Mode#Any], the users of any other client are asked first to
/// allow it, on a page that shows its name and host.
///
/// @param mode         which clients of documents are accepted
/// @param trustedHosts the hosts of the clients whose users aren't asked: a host, e.g. `agent.example.com`, or `*.`
///                     and a domain, e.g. `*.example.com`, for any host below the domain, but not the domain itself,
///                     on port 443 only, or followed by `:` and the port it is trusted on instead, e.g.
///                     `agent.example.com:8443`, as another port of a host may be another party's server
record MetadataDocumentPolicy(Mode mode, List<String> trustedHosts) {

  enum Mode {
    /// No client is identified by a document, the default: a client id which is a URL is not a client id
    None,
    /// Only the clients of the trusted hosts, whose users sign in without being asked
    Trusted,
    /// The clients of any host, whose users are asked to allow the client unless its host is trusted
    Any
  }

  static final MetadataDocumentPolicy Disabled = new MetadataDocumentPolicy(Mode.None, List.of());

  private static final Pattern label = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
  private static final Pattern port = Pattern.compile("[1-9][0-9]{0,4}");

  MetadataDocumentPolicy {
    trustedHosts = List.copyOf(trustedHosts);
    if (trustedHosts.stream().anyMatch(host -> !isValidHost(host)))
      throw new IllegalArgumentException("A trusted host must be a host name in lowercase, or *. and a domain, optionally with a port");
  }

  /// Whether the host is a host name in lowercase, of labels of letters, digits and hyphens, or `*.` and such a name,
  /// optionally followed by `:` and a port
  static boolean isValidHost(String host) {
    int colon = host.indexOf(':');
    if (colon >= 0) {
      String number = host.substring(colon + 1);
      if (!port.matcher(number).matches() || Integer.parseInt(number) > 65535)
        return false;
      host = host.substring(0, colon);
    }
    String name = host.startsWith("*.") ? host.substring(2) : host;
    return !name.isEmpty() && name.length() <= 253 && List.of(name.split("\\.", -1)).stream().allMatch(l -> label.matcher(l).matches());
  }

  /// Whether any client is identified by a document
  boolean enabled() {
    return mode != Mode.None;
  }

  /// Whether the client id is the URL of a document of a client the identity provider may accept, whose host is told
  /// by [#trust(String)]
  boolean accepts(String clientId) {
    return enabled() && Clients.isMetadataDocumentClientId(clientId);
  }

  /// How far the host of the client id of a document is trusted: [Authorizations#Trusted],
  /// [Authorizations#ConsentRequired] or [Authorizations#NotAllowed]
  String trust(String clientId) {
    URI uri = URI.create(clientId);
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    int port = uri.getPort() == -1 ? 443 : uri.getPort();
    if (trustedHosts.stream().anyMatch(trusted -> matches(trusted, host, port)))
      return Authorizations.Trusted;
    return mode == Mode.Any ? Authorizations.ConsentRequired : Authorizations.NotAllowed;
  }

  /// Whether the host of the client id is one of the trusted hosts listed as it is, not by `*.` and a domain, below which
  /// anyone may name any number of hosts, e.g. to fill the lookups of the trusted hosts with names no cache has
  boolean isTrustedHostListed(String clientId) {
    URI uri = URI.create(clientId);
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    int port = uri.getPort() == -1 ? 443 : uri.getPort();
    return trustedHosts.stream().filter(trusted -> !trusted.startsWith("*.")).anyMatch(trusted -> matches(trusted, host, port));
  }

  /// Whether the trusted host, with its port or 443, is that of the client id
  private static boolean matches(String trusted, String host, int port) {
    int colon = trusted.indexOf(':');
    int trustedPort = colon >= 0 ? Integer.parseInt(trusted.substring(colon + 1)) : 443;
    String name = colon >= 0 ? trusted.substring(0, colon) : trusted;
    return port == trustedPort && (name.startsWith("*.") ? host.endsWith(name.substring(1)) : host.equals(name));
  }

}
