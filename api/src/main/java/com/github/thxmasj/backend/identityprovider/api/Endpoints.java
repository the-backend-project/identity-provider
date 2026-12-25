package com.github.thxmasj.backend.identityprovider.api;

import static com.github.thxmasj.backend.core.Validated.invalid;
import static com.github.thxmasj.backend.core.Validated.valid;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.TransitionModelBuilder.TransitionContext;
import com.github.thxmasj.backend.core.Validated;
import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpRequest.Method;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.Masking;
import com.github.thxmasj.backend.http.inbox.Refused;
import com.github.thxmasj.backend.transport.inbox.Authorization;
import com.github.thxmasj.backend.http.inbox.Cookies;
import com.github.thxmasj.backend.http.inbox.DPoPProofs;
import com.github.thxmasj.backend.http.inbox.PresentedToken;
import com.github.thxmasj.backend.http.inbox.Form;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.identityprovider.Authorizations;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Replies.Redirect;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import com.github.thxmasj.backend.identityprovider.Scopes;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.Upstream;
import java.net.URI;
import tools.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/// The endpoints of the identity provider: what the inbox requests do with the credentials of the requests, and the
/// requests answered at once. Credentials are handled in the session of a request and kept out of the event log:
/// client secrets are hashed by the content parsers, generated secrets and codes only reach the responses, which the
/// event log masks, tokens are signed by the response creators and verified by the content parsers, and the secrets of
/// imported clients are verified against their BCrypt hashes. The event log only records hashes, the claims of the
/// tokens and the claims of the users signed in.
///
/// The requests answered at once, such as the health check, the public keys, the metadata, and the requests refused
/// before they reach the entities of the identity provider, e.g. without client authentication, are not stored.
final class Endpoints {

  /// The start of the name of the cookie holding the secret of a sign-in with an upstream provider, see
  /// [#cookieName(String, String)]
  static final String cookiePrefix = "idp_authorization_";
  /// The start of the name of the cookie binding the answer of the consent page to the browser it was shown in, see
  /// [#consentCookieName(String)]
  static final String consentCookiePrefix = "idp_consent_";
  /// The path the consent page sends the user's answer to
  static final String consentPath = "/authorize/consent";
  /// The path of the callback of the only upstream provider, and the start of those of several
  private static final String callbackPath = "/callback";
  /// How long a user has to sign in with the upstream provider
  private static final Duration signInLifetime = Duration.ofMinutes(10);
  /// The headers keeping a response out of caches, RFC 6749 section 5.1
  private static final Headers noCache = Headers.builder().add("Cache-Control", "no-store").add("Pragma", "no-cache").build();
  /// The token type of an access token, RFC 8693 section 3, the only type of token exchanged
  private static final String AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";
  /// The value of [Inbox#InternalHeader] of the registrations of the identity provider itself, which no other request
  /// knows, as it is generated for the process and masked in the event log
  private static final String internalKey = Secrets.generate();

  private final Keys keys;
  private final ClientAssertions assertions;
  /// The DPoP proofs of the token requests and of the requests with access tokens bound by DPoP, made for URLs of the
  /// issuer
  private final DPoPProofs proofs;
  private final List<Upstream> upstreams;
  private final String metadata;
  /// The BCrypt hashes of the secrets of the imported clients, by client id
  private final Map<String, String> importedSecretHashes;
  /// Which clients of Client ID Metadata Documents are accepted
  private final MetadataDocumentPolicy metadataDocuments;

  /// @param keys      the signing keys, or null for an inbox only giving its entity types
  /// @param upstreams the providers users sign in with, none if users can't sign in. They are discovered here, if they
  ///                  aren't already, as the response to an authorization request is created at once with the URL of
  ///                  the provider, so this blocks until each provider has answered, or fails if one can't be used.
  ///                  Serving discovers them before, waiting for a provider that is starting, see
  ///                  [OpenIdConnectClient#discover(Duration)].
  /// @param metadataDocuments which clients of Client ID Metadata Documents are accepted
  Endpoints(Keys keys, List<Upstream> upstreams, Map<String, String> importedSecretHashes, MetadataDocumentPolicy metadataDocuments) {
    this.keys = keys;
    this.assertions = keys != null ? new ClientAssertions(keys.issuer(), keys.clock()) : null;
    this.proofs = keys != null ? new DPoPProofs(keys.issuer(), keys.clock()) : null;
    this.upstreams = List.copyOf(upstreams);
    if (keys != null)
      for (Upstream upstream : upstreams)
        upstream.client().discover()
            .onErrorMap(e -> new IllegalStateException("The upstream provider " + (upstream.id() != null ? upstream.id() + " " : "") + "can't be used: " + e.getMessage(), e))
            .block();
    this.metadataDocuments = metadataDocuments;
    this.metadata = keys != null ? metadata(keys, !upstreams.isEmpty(), metadataDocuments.enabled()) : null;
    this.importedSecretHashes = Map.copyOf(importedSecretHashes);
  }

  List<Upstream> upstreams() {
    return upstreams;
  }

  MetadataDocumentPolicy metadataDocuments() {
    return metadataDocuments;
  }

  /// The path of the callback of an upstream provider, where it redirects users back to: `/callback/<id>`, or
  /// `/callback` for the only one, whose id is null
  static String callbackPath(String upstream) {
    return upstream != null ? callbackPath + "/" + upstream : callbackPath;
  }

  /// The upstream provider whose callback the path is, if it is one
  Optional<Upstream> callbackUpstream(String path) {
    return upstreams.stream().filter(upstream -> callbackPath(upstream.id()).equals(path)).findFirst();
  }

  /// The upstream provider of the id, null for the only one
  private Upstream upstream(String id) {
    return upstreams.stream()
        .filter(upstream -> Objects.equals(upstream.id(), id))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("No upstream provider " + id));
  }

  /// The response of a request answered at once, or null for a request for the entities of the identity provider. It
  /// is asked for both when the inbox request of the requests answered at once matches a request and when it parses it,
  /// which takes little, as a request with an access token or to the token endpoint is answered by the other inbox
  /// requests: their authorizers verify the tokens, and the token requests refuse invalid requests to the token
  /// endpoint.
  HttpResponse<byte[]> immediate(HttpRequest<byte[]> request) {
    String path = request.uri().getPath();
    if (!upstreams.isEmpty()) {
      if (callbackUpstream(path).isPresent())
        return request.method() == Method.GET ? callbackRefusal(request, callbackUpstream(path).get().id()) : methodNotAllowed("GET");
      switch (path) {
        case "/.well-known/openid-configuration" -> {
          return get(request, () -> response(200, "OK", "application/json", metadata));
        }
        case "/authorize" -> {
          if (request.method() != Method.GET)
            return methodNotAllowed("GET");
          // A request without a valid client id and redirect URI can't be redirected to the client
          Validated<Authorizations.Request> parsed = Inbox.authorizationRequest(request, upstreams, metadataDocuments);
          if (parsed.isInvalid())
            return errorPage("The sign-in request is invalid or has already been used");
          // A request which hasn't chosen one of several providers, and has no error to tell the client, is answered
          // with the page to choose one on, which sends it again with the provider chosen
          if (parsed.validValue().error() == null && parsed.validValue().upstream() == null && upstreams.size() > 1)
            return chooser(request);
          return null;
        }
        case consentPath -> {
          return request.method() == Method.POST ? consentRefusal(request) : methodNotAllowed("POST");
        }
        case "/userinfo" -> {
          return request.method() == Method.GET ? withoutToken(request) : methodNotAllowed("GET");
        }
        default -> {}
      }
    }
    return switch (path) {
      case "/health" -> get(request, () -> response(200, "OK", "text/plain", "OK"));
      case "/.well-known/jwks.json" -> get(request, () -> response(200, "OK", "application/jwk-set+json", keys.publicKeys()));
      case "/.well-known/oauth-authorization-server" -> get(request, () -> response(200, "OK", "application/json", metadata));
      case "/token" -> request.method() != Method.POST ? methodNotAllowed("POST") : unauthenticatedRefusal(request);
      case "/clients" -> request.method() != Method.POST ? methodNotAllowed("POST") : isInternal(request) ? null : withoutToken(request);
      default -> response(404, "Not Found", null, null);
    };
  }

  // The token endpoint

  /// A request to the token endpoint of RFC 6749 section 3.2, parsed once: refused at the endpoint, a token request of
  /// the client credentials grant, a code redemption of the authorization code grant, a token exchange of RFC 8693, or
  /// a refresh of the refresh token grant, of which one is not null
  ///
  /// @param refusal           why the request is refused, if it is invalid or isn't authenticated
  /// @param clientCredentials a token request, with the hash of the secret of the client or its client assertion
  /// @param codeRedemption    a code redemption, with the hash of the secret of the client or its client assertion,
  ///                          and the hashes of the code and the code verifier, which is the S256 challenge of the
  ///                          verifier
  /// @param tokenExchange     a token exchange, with the hash of the secret of the client or its client assertion, and
  ///                          the claims of the subject token, which is verified here
  /// @param refresh           a refresh, with the hash of the secret of the client or its client assertion, and the hash
  ///                          of the refresh token
  record TokenEndpointRequest(Tokens.Refusal refusal, Tokens.Request clientCredentials, Tokens.CodeRequest codeRedemption, Tokens.ExchangeRequest tokenExchange, Tokens.RefreshRequest refresh) {

    /// @param asserted whether the client authenticated with a client assertion, rather than by the Authorization header
    static TokenEndpointRequest refused(String clientId, boolean asserted, String error, String description) {
      return refused(new Tokens.Refusal(clientId, error, description, null, asserted));
    }

    static TokenEndpointRequest refused(Tokens.Refusal refusal) {
      return new TokenEndpointRequest(refusal, null, null, null, null);
    }

  }

  /// The credentials of a request to the token endpoint, or why it isn't authenticated. They are parsed both by the
  /// requests answered at once, to find those which aren't authenticated, and by the content parser of the token
  /// endpoint, which the inbox asks separately, so that a request with a client assertion has its form and assertion
  /// parsed by each.
  private sealed interface Credentials {

    /// A request which isn't authenticated, answered at once and not stored, as anyone can send it
    ///
    /// @param asserted whether the request has a client assertion, rather than an Authorization header or no
    ///                 credentials, so that its refusal has no challenge of HTTP Basic
    static Credentials refused(boolean asserted, String error, String description) {
      return new Unauthenticated(new Tokens.Refusal(null, error, description, null, asserted));
    }

    /// A request which isn't authenticated
    record Unauthenticated(Tokens.Refusal refusal) implements Credentials {}

    /// The client id and secret of a Basic Authorization header. The form of the request is parsed only by the content
    /// parser, so that an invalid form of an authenticated client is stored as a refusal of its token request.
    record Basic(String clientId, String secret) implements Credentials {}

    /// The client assertion of a client, with the form it was parsed from
    record Asserted(ClientAssertions.Assertion assertion, Map<String, String> form) implements Credentials {}

    /// The `client_id` of the form of a request without credentials, which the token request refuses unless it is
    /// that of a public client
    record Public(String clientId, Map<String, String> form) implements Credentials {}

  }

  /// The credentials of a request to the token endpoint. A request which isn't a form, has several Authorization
  /// headers, or has neither Basic credentials, a client assertion of a client nor, without an Authorization header,
  /// the `client_id` of a public client, isn't authenticated. A secret in the
  /// form of a request without credentials is an invalid request, as RFC 6749 refuses it rather than as a failed client
  /// authentication, and so is a client assertion with an Authorization header of any kind, as a client authenticates
  /// with one method, RFC 6749 section 2.3.
  private static Credentials credentials(HttpRequest<byte[]> request) {
    // Credentials sent more than once are an invalid request, RFC 6749 section 5.2
    if (request.headerValues("Authorization").size() > 1)
      return Credentials.refused(false, "invalid_request", "Several Authorization headers");
    if (!Masking.isForm(request))
      return Credentials.refused(false, "invalid_request", "Content-Type must be application/x-www-form-urlencoded");
    String authorization = request.singleHeaderValue("Authorization");
    Optional<Credentials.Basic> basic = basicCredentials(authorization);
    // A refusal of an authenticated client, e.g. of an invalid form, is stored as its token request
    if (basic.isPresent())
      return basic.get();
    Map<String, String> form;
    try {
      form = Form.parse(request.body());
    } catch (IllegalArgumentException e) {
      return Credentials.refused(false, "invalid_request", e.getMessage());
    }
    if (!form.containsKey("client_assertion") && !form.containsKey("client_assertion_type")) {
      if (form.containsKey("client_secret"))
        return Credentials.refused(false, "invalid_request", "Clients must authenticate with HTTP Basic or a client assertion");
      // A public client names itself by client_id, RFC 6749 section 3.2.1. Whether it is public is told by the token
      // request, so that a confidential client without credentials is refused as any failed client authentication.
      if (authorization == null && form.get("client_id") != null && !form.get("client_id").isEmpty())
        return new Credentials.Public(form.get("client_id"), form);
      return Credentials.refused(false, "invalid_client", "Clients must authenticate with HTTP Basic or a client assertion, or name themselves by client_id as public clients");
    }
    if (authorization != null)
      return Credentials.refused(true, "invalid_request", "Clients must authenticate with one method only");
    if (!ClientAssertions.Type.equals(form.get("client_assertion_type")))
      return Credentials.refused(true, "invalid_request", "client_assertion_type must be " + ClientAssertions.Type);
    if (!form.containsKey("client_assertion"))
      return Credentials.refused(true, "invalid_request", form.containsKey("client_secret") ?
          "Clients must authenticate with one method only" :
          "client_assertion is missing");
    // An assertion which isn't of a client can't be told apart from noise, and is refused as a request without
    // credentials. One of a client with a secret too is stored as a refusal of the client, as with Basic credentials.
    ClientAssertions.Assertion assertion = ClientAssertions.parse(form.get("client_assertion"));
    if (assertion == null && form.containsKey("client_secret"))
      return Credentials.refused(true, "invalid_request", "Clients must authenticate with one method only");
    if (assertion == null)
      return Credentials.refused(true, "invalid_client", "Client authentication failed");
    return new Credentials.Asserted(assertion, form);
  }

  /// The error response of RFC 6749 section 5.2 to a request to the token endpoint which isn't authenticated, or null
  /// if it is. A failed client authentication is a 401 with the challenge of HTTP Basic, or a 400 if the request has a
  /// client assertion (see [Tokens#status(Tokens.Refusal)]).
  private HttpResponse<byte[]> unauthenticatedRefusal(HttpRequest<byte[]> request) {
    if (!(credentials(request) instanceof Credentials.Unauthenticated(Tokens.Refusal refusal)))
      return null;
    int status = Tokens.status(refusal);
    var headers = noStore(Headers.none());
    if (status == 401)
      headers = headers.with("WWW-Authenticate", basicChallenge());
    byte[] body = Reply.error(status, refusal.error(), refusal.description()).body().getBytes(UTF_8);
    return new HttpResponse<>(status, status == 401 ? "Unauthorized" : "Bad Request", headers, body);
  }

  /// The request to the token endpoint, which is always valid, as a refusal is answered by the token requests. One
  /// which isn't authenticated is answered at once, and doesn't get here. A request with a DPoP proof, RFC 9449
  /// section 5, has it verified here, and claimed by the token request, which binds the access token to its key.
  Validated<TokenEndpointRequest> tokenEndpointRequest(HttpRequest<byte[]> request) {
    return switch (credentials(request)) {
      case Credentials.Unauthenticated(Tokens.Refusal refusal) -> valid(TokenEndpointRequest.refused(refusal));
      case Credentials.Asserted(ClientAssertions.Assertion assertion, Map<String, String> form) ->
          valid(assertedTokenEndpointRequest(form, assertion, proof(request)));
      case Credentials.Public(String clientId, Map<String, String> form) ->
          valid(tokenEndpointRequest(form, clientId, null, null, proof(request)));
      case Credentials.Basic(String clientId, String secret) -> basicTokenEndpointRequest(request, clientId, secret);
    };
  }

  /// The request to the token endpoint of a client with Basic credentials, whose form is parsed here
  private Validated<TokenEndpointRequest> basicTokenEndpointRequest(HttpRequest<byte[]> request, String clientId, String secret) {
    Validated<Tokens.DPoPProof> proof = proof(request);
    Map<String, String> form;
    try {
      form = Form.parse(request.body());
    } catch (IllegalArgumentException e) {
      return valid(TokenEndpointRequest.refused(clientId, false, "invalid_request", e.getMessage()));
    }
    // A client authenticates with one method, RFC 6749 section 2.3
    if (form.containsKey("client_secret") || form.containsKey("client_assertion") || form.containsKey("client_assertion_type"))
      return valid(TokenEndpointRequest.refused(clientId, false, "invalid_request", "Clients must authenticate with one method only"));
    return valid(tokenEndpointRequest(form, clientId, secret, null, proof));
  }

  /// The DPoP proof of a request to the token endpoint, verified for the endpoint, or null if it has none. The token
  /// request claims its `jti`.
  ///
  /// @return the proof, or why it is invalid, which only the event log is told
  private Validated<Tokens.DPoPProof> proof(HttpRequest<byte[]> request) {
    List<String> headers = request.headerValues("DPoP");
    if (headers.isEmpty())
      return null;
    if (headers.size() > 1)
      return invalid("Several DPoP headers");
    Validated<DPoPProofs.Proof> verified = proofs().verify(headers.getFirst(), request, null);
    return verified.isInvalid() ?
        invalid(verified.invalidReason()) :
        valid(new Tokens.DPoPProof(verified.validValue().jkt(), verified.validValue().jti()));
  }

  /// The request of a client authenticating with a client assertion, of `private_key_jwt`. The claims of the assertion
  /// are checked here, and its signature by the token request, with the keys of the client. An assertion which isn't
  /// valid is refused as a failed client authentication, whatever is wrong with it, which only the event log is told.
  private TokenEndpointRequest assertedTokenEndpointRequest(Map<String, String> form, ClientAssertions.Assertion assertion, Validated<Tokens.DPoPProof> proof) {
    String clientId = assertion.clientId();
    // A client authenticates with one method, RFC 6749 section 2.3
    if (form.containsKey("client_secret"))
      return TokenEndpointRequest.refused(clientId, true, "invalid_request", "Clients must authenticate with one method only");
    ClientAssertions.Checked checked = assertions().check(assertion);
    if (checked.jti() == null)
      return TokenEndpointRequest.refused(new Tokens.Refusal(clientId, "invalid_client", "Client authentication failed", checked.invalid(), true));
    return tokenEndpointRequest(form, clientId, null, new Tokens.ClientAssertion(assertion.jwt(), checked.jti()), proof);
  }

  /// The client assertions, which an inbox for its entity types only, without keys, has not
  private ClientAssertions assertions() {
    if (assertions == null)
      throw new IllegalStateException("The inbox of the identity provider for its entity types only serves no requests, as it has no keys");
    return assertions;
  }

  /// The DPoP proofs, which an inbox for its entity types only, without keys, has not
  private DPoPProofs proofs() {
    if (proofs == null)
      throw new IllegalStateException("The inbox of the identity provider for its entity types only serves no requests, as it has no keys");
    return proofs;
  }

  /// @param secret    the secret of the client, or null if it authenticates with the assertion or is public
  /// @param assertion the client assertion of the client, or null if it authenticates with the secret or is public
  /// @param proof     the DPoP proof of the request, or null if it has none. An invalid one is refused, as RFC 9449
  ///                  section 5.1 says, with the reason in the event log only.
  private TokenEndpointRequest tokenEndpointRequest(Map<String, String> form, String clientId, String secret, Tokens.ClientAssertion assertion, Validated<Tokens.DPoPProof> proof) {
    if (form.containsKey("client_id") && !form.get("client_id").equals(clientId))
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "client_id does not match the authenticated client");
    String grantType = form.get("grant_type");
    if (grantType == null)
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "grant_type is missing");
    if (!Clients.grantTypes.contains(grantType))
      return TokenEndpointRequest.refused(clientId, assertion != null, "unsupported_grant_type", "Only the grants " + String.join(", ", Clients.grantTypes) + " are supported");
    if (!Clients.isValidClientId(clientId) && !acceptsDocumentClient(clientId))
      return TokenEndpointRequest.refused(null, assertion != null, "invalid_client", "Client authentication failed");
    if (proof != null && proof.isInvalid())
      return TokenEndpointRequest.refused(Tokens.invalidProof(clientId, assertion != null, proof.invalidReason()));
    Tokens.DPoPProof verifiedProof = proof != null ? proof.validValue() : null;
    // One resource at most, as a token has one audience. A form with several is refused as a repeated parameter.
    if (form.containsKey("resource") && !Clients.isValidResource(form.get("resource")))
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_target", "resource must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    if (grantType.equals(Clients.TokenExchange))
      return tokenExchange(form, clientId, secret, assertion, verifiedProof);
    // RFC 8693 defines audience for the token exchange only. A client that names its target with it in another grant is
    // refused, rather than given a token for another audience without knowing.
    if (form.containsKey("audience"))
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "audience is only for the token exchange grant: name the resource with resource");
    if (grantType.equals(Clients.ClientCredentials)) {
      if (form.containsKey("scope") && !Scopes.isValid(form.get("scope")))
        return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_scope", "scope must be a space separated list of scopes");
      return new TokenEndpointRequest(null, new Tokens.Request(clientId, secretHash(clientId, secret), assertion, form.get("scope"), verifiedProof, Clients.normalized(form.get("resource"))), null, null, null);
    }
    if (grantType.equals(Clients.RefreshToken))
      return refresh(form, clientId, secret, assertion, verifiedProof);
    String code = form.get("code");
    String verifier = form.get("code_verifier");
    if (code == null || code.isEmpty())
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "code is missing");
    if (form.get("redirect_uri") == null)
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "redirect_uri is missing");
    if (verifier != null && !Inbox.codeChallengePattern.matcher(verifier).matches())
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "code_verifier is invalid");
    return new TokenEndpointRequest(null, null, new Tokens.CodeRequest(
        clientId,
        secretHash(clientId, secret),
        assertion,
        Secrets.hash(code),
        form.get("redirect_uri"),
        verifier != null ? Secrets.hash(verifier) : null,
        verifiedProof,
        Clients.normalized(form.get("resource")),
        newRefreshToken()
    ), null, null);
  }

  /// A refresh of RFC 6749 section 6, with the refresh token, of which only the hash goes on, an optional `scope`,
  /// which narrows that of the access token, and an optional `resource`, which must be that of the authorization request
  private TokenEndpointRequest refresh(Map<String, String> form, String clientId, String secret, Tokens.ClientAssertion assertion, Tokens.DPoPProof proof) {
    String refreshToken = form.get("refresh_token");
    if (refreshToken == null || refreshToken.isEmpty())
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_request", "refresh_token is missing");
    if (form.containsKey("scope") && !Scopes.isValid(form.get("scope")))
      return TokenEndpointRequest.refused(clientId, assertion != null, "invalid_scope", "scope must be a space separated list of scopes");
    return new TokenEndpointRequest(null, null, null, null, new Tokens.RefreshRequest(
        clientId,
        secretHash(clientId, secret),
        assertion,
        Secrets.hash(refreshToken),
        form.get("scope"),
        proof,
        Clients.normalized(form.get("resource")),
        newRefreshToken()
    ));
  }

  /// The refresh token issued by a request if its client may use the refresh token grant, generated here, so that only
  /// its hash enters the event log, and the token the response, which the event log masks. The token request binds it
  /// to a key, if it is to be bound.
  private static Tokens.NewRefreshToken newRefreshToken() {
    return new Tokens.NewRefreshToken(Secrets.generate(), null);
  }

  /// A token exchange of RFC 8693 section 2.1, of an access token issued here for a token for a client, the target,
  /// which the request names by `resource`, its resource, or by `audience`, its resource or client id. It names one
  /// target, and has no actor token. The subject token is verified here, and the token exchange refuses it if it is
  /// invalid, once the client is authenticated, with the reason in the event log only.
  private TokenEndpointRequest tokenExchange(Map<String, String> form, String clientId, String secret, Tokens.ClientAssertion assertion, Tokens.DPoPProof proof) {
    boolean asserted = assertion != null;
    String subjectToken = form.get("subject_token");
    if (subjectToken == null || subjectToken.isEmpty())
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_request", "subject_token is missing");
    if (!AccessTokenType.equals(form.get("subject_token_type")))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_request", "subject_token_type must be " + AccessTokenType);
    if (form.containsKey("actor_token") || form.containsKey("actor_token_type"))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_request", "Actor tokens are not supported");
    if (form.containsKey("requested_token_type") && !AccessTokenType.equals(form.get("requested_token_type")))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_request", "requested_token_type must be " + AccessTokenType);
    if (form.containsKey("resource") && form.containsKey("audience"))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_target", "Only one of resource and audience may be given");
    String target = form.containsKey("resource") ? form.get("resource") : form.get("audience");
    if (target == null)
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_request", "resource or audience is required");
    if (!Clients.isValidTarget(target))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_target", "audience must be a client id or an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    if (form.containsKey("scope") && !Scopes.isValid(form.get("scope")))
      return TokenEndpointRequest.refused(clientId, asserted, "invalid_scope", "scope must be a space separated list of scopes");
    Optional<Tokens.SubjectToken> verified = keys.subjectToken(subjectToken);
    return new TokenEndpointRequest(null, null, null, new Tokens.ExchangeRequest(
        clientId,
        secretHash(clientId, secret),
        assertion,
        verified.orElse(null),
        verified.isEmpty() ? keys.invalidSubjectToken(subjectToken) : null,
        Clients.normalized(target),
        form.get("scope"),
        proof
    ), null);
  }

  /// Whether the client id is that of a client of a Client ID Metadata Document which the policy accepts, now that it
  /// redeems a code or refreshes, as its host may no longer be allowed since the user signed in
  private boolean acceptsDocumentClient(String clientId) {
    return metadataDocuments.accepts(clientId) && !Authorizations.NotAllowed.equals(metadataDocuments.trust(clientId));
  }

  /// The hash the state machine compares with that of the client, or null if the client authenticates with a client
  /// assertion. The secret of an imported client is verified here against its BCrypt hash, see [ImportedClients].
  private String secretHash(String clientId, String secret) {
    if (secret == null)
      return null;
    String bcryptHash = importedSecretHashes.get(clientId);
    return bcryptHash != null ? ImportedClients.secretHash(secret, bcryptHash) : Secrets.hash(secret);
  }

  /// The response of the token endpoint: the access token response of RFC 6749 section 5.1, with the tokens signed from
  /// the claims the state machine issued, with the ID token of OpenID Connect Core section 3.1.3.3 for a code
  /// redemption or a refresh, and its refresh token if it has one, and the issued token type of RFC 8693 section 2.2.1 for a token exchange, or the error response of
  /// section 5.2, with the challenge of HTTP Basic for a failed client
  /// authentication, which is a 401 only by the Authorization header (see [Tokens#status(Tokens.Refusal)])
  HttpResponse<byte[]> tokenEndpointResponse(TransitionContext<Reply> c) {
    HttpResponse<byte[]> issued = Inbox.reply(c);
    return switch (issued.statusCode()) {
      case 200 -> new HttpResponse<>(200, "OK", noStore(issued.headers()), DataType.objectMapper.writeValueAsBytes(signed(issued.body())));
      case 401 -> withHeader(issued, "WWW-Authenticate", basicChallenge());
      default -> issued;
    };
  }

  /// The body of the access token response of the tokens issued, of a code redemption or a refresh if they have an ID
  /// token
  private Map<String, Object> signed(byte[] issued) {
    // Parsed once, and read as user tokens or as an access token
    JsonNode tree = DataType.objectMapper.readTree(issued);
    Tokens.UserTokens userTokens = tree.has("idToken") ? DataType.objectMapper.treeToValue(tree, Tokens.UserTokens.class) : null;
    Tokens.IssuedToken accessToken = userTokens != null ?
        userTokens.accessToken() :
        DataType.objectMapper.treeToValue(tree, Tokens.IssuedToken.class);
    var body = new LinkedHashMap<String, Object>();
    body.put("access_token", keys.sign(accessToken));
    // An access token bound to the key of a DPoP proof is of the token type DPoP, RFC 9449 section 5
    body.put("token_type", accessToken.jkt() != null ? "DPoP" : "Bearer");
    body.put("expires_in", accessToken.expiresAt() - accessToken.issuedAt());
    body.put("scope", accessToken.scope());
    if (userTokens != null && userTokens.refreshToken() != null)
      body.put("refresh_token", userTokens.refreshToken());
    if (userTokens != null)
      body.put("id_token", keys.sign(userTokens.idToken()));
    // Only a token exchanged has an actor
    if (accessToken.act() != null)
      body.put("issued_token_type", AccessTokenType);
    return body;
  }


  // The registration endpoint

  /// Authorizes a registration for the client of its access token, a bearer token or one bound by DPoP with its proof,
  /// which must have the registration scope
  Authorization<Refused> registrationAuthorization(HttpRequest<byte[]> request, Clients.RegistrationRequest registration) {
    return HttpInbox.<Clients.RegistrationRequest>accessToken(keys::verifyForIdentityProvider, proofs(), realm(), (_, principal) -> Optional.of(principal.clientId()), Clients.RegistrationScope)
        .apply(request, registration);
  }

  /// A registration, on behalf of the client the authorizer authorizes it for. The secret of the new client is
  /// generated here, so only its hash enters the event log, and the secret the response, which the event log masks.
  Validated<Clients.RegistrationRequest> registration(HttpRequest<byte[]> request) {
    String secret = Secrets.generate();
    Validated<Clients.Registration> registration = Inbox.registration(request, Secrets.hash(secret));
    // A client of private_key_jwt has no secret
    return registration.isInvalid() ?
        invalid(registration.invalidReason()) :
        valid(new Clients.RegistrationRequest(registration.validValue(), registration.validValue().secretHash() != null ? secret : null));
  }

  /// The client information response of RFC 7591 section 3.2.1, with the secret, which is not to be cached
  static HttpResponse<byte[]> registered(TransitionContext<Reply> c) {
    HttpResponse<byte[]> registered = Inbox.reply(c);
    if (registered.statusCode() != 201)
      return registered;
    return new HttpResponse<>(201, "Created", noStore(registered.headers()), registered.body());
  }

  /// A registration by the identity provider itself, e.g. of the bootstrap client, with the hash of the secret of the
  /// client, as the registrar
  static HttpRequest<byte[]> internalRegistration(String registeredBy, String secretHash, byte[] body) {
    var headers = Headers.of(
        "Content-Type", "application/json",
        Inbox.InternalHeader, internalKey,
        Inbox.RegisteredByHeader, registeredBy,
        Inbox.SecretHashHeader, secretHash
    );
    return new HttpRequest<>(Method.POST, URI.create("/clients"), headers, body);
  }

  /// Whether the request is a registration of the identity provider itself
  static boolean isInternal(HttpRequest<byte[]> request) {
    // In constant time, so the time taken doesn't tell how much of the key is right
    return Secrets.matches(request.singleHeaderValue(Inbox.InternalHeader), internalKey);
  }

  // Signing users in

  /// The authorization endpoint of RFC 6749 section 3.1. The state machine checks the request, and the user is
  /// redirected to the upstream provider chosen to sign in, or back to the client with an error. The secret of the
  /// sign-in with the upstream provider is generated here and kept in a cookie, which binds it to the browser the user
  /// started it in, and which the event log masks. The cookie is named after the provider chosen, and is sent to its
  /// callback only, so a user returning to the callback of another provider, e.g. by an attacker mixing up the
  /// providers, has no secret there and is refused, whatever cookies the browser sends.
  HttpResponse<byte[]> authorizationResponse(TransitionContext<Reply> c) {
    HttpResponse<byte[]> response = Inbox.reply(c);
    return switch (response.statusCode()) {
      case 200 -> {
        JsonNode started = DataType.objectMapper.readTree(response.body());
        String authorization = started.get("authorization").asString();
        // A client of a metadata document whose host isn't trusted, which the user is asked to allow first
        if (started.has("consent"))
          yield consentPage(authorization, started.get("consent"), started.get("token").asString());
        Upstream upstream = upstream(started.has("upstream") ? started.get("upstream").asString() : null);
        String secret = Secrets.generate();
        // The upstream provider is discovered by the constructor, before any request, and its discovery is kept, so the
        // URL is there at once, on this thread, whatever the timing
        URI url = upstream.client().authorizationUrl(authorization, secret).toFuture().getNow(null);
        if (url == null)
          throw new IllegalStateException("The upstream provider is not discovered");
        var headers = Headers.builder()
            .add(noCache)
            .add("Location", url.toString())
            .add("Set-Cookie", cookie(cookieName(upstream.id(), authorization), secret, signInLifetime, callbackPath(upstream.id())))
            .build();
        yield new HttpResponse<>(302, "Found", headers, null);
      }
      case 302 -> redirect(response);
      default -> errorPage(response);
    };
  }

  /// The answer of the user on the consent page, to the authorization waiting for it
  ///
  /// @param allowed   whether the user allowed the client
  /// @param tokenHash the hash of the token of the answer, which the authorization compares with that of the page shown
  record ConsentAnswer(UUID authorization, boolean allowed, String tokenHash) {}

  /// The answer of the user on the consent page, which [#consentRefusal(HttpRequest)] has found valid
  Validated<ConsentAnswer> consentAnswer(HttpRequest<byte[]> request) {
    Map<String, String> form = Form.parse(request.body());
    return valid(new ConsentAnswer(UUID.fromString(form.get("authorization")), "allow".equals(form.get("decision")), Secrets.hash(form.get("token"))));
  }

  /// The redirect of the user to the upstream provider, or to the client with `access_denied`, or the error page, and
  /// the cookie of the consent page cleared
  HttpResponse<byte[]> consentResponse(TransitionContext<Reply> c) {
    HttpRequest<byte[]> answer = c.log().oneIfExists(HttpInbox.RequestAccepted)
        .map(accepted -> accepted.t1())
        .orElseThrow(() -> new IllegalStateException("The answer of the response is not in the session"));
    String authorization = Form.parse(answer.body()).get("authorization");
    HttpResponse<byte[]> response = authorizationResponse(c);
    // Beside the cookie of the sign-in with the upstream provider, if the user allowed the client
    return new HttpResponse<>(response.statusCode(), response.reasonPhrase(), response.headers().plus("Set-Cookie", consentCookie(authorization, "", Duration.ZERO)), response.body());
  }

  /// The refusal of an answer on the consent page which isn't one, or isn't sent from the browser the page was shown in,
  /// or null. The page has a token which is also in a cookie sent to the path of the answer only, and only from the
  /// identity provider's own pages (`SameSite=Strict`), so that another site can't answer for the user, nor a link skip
  /// the page. The authorization checks that the token is that of the page shown, of which it has the hash, so that no
  /// one can make up a token and a cookie to match.
  private static HttpResponse<byte[]> consentRefusal(HttpRequest<byte[]> request) {
    if (!Masking.isForm(request))
      return errorPage("The answer is invalid");
    Map<String, String> form;
    try {
      form = Form.parse(request.body());
    } catch (IllegalArgumentException e) {
      return errorPage("The answer is invalid");
    }
    String authorization = form.get("authorization");
    try {
      UUID.fromString(authorization != null ? authorization : "");
    } catch (IllegalArgumentException e) {
      return errorPage("The answer is invalid");
    }
    if (!"allow".equals(form.get("decision")) && !"deny".equals(form.get("decision")))
      return errorPage("The answer is invalid");
    String cookie = Cookies.value(request, consentCookieName(authorization));
    if (cookie == null || form.get("token") == null || !Secrets.matches(form.get("token"), cookie))
      return errorPage("The sign-in has expired, or was started in another browser. Please sign in again.");
    return null;
  }

  /// The name of the cookie of the consent page of an authorization, `idp_consent_<authorization>`
  static String consentCookieName(String authorization) {
    return consentCookiePrefix + authorization;
  }

  /// The cookie of the consent page, only sent with the answer, and only from the identity provider's own pages
  private String consentCookie(String authorization, String token, Duration maxAge) {
    return consentCookieName(authorization) + "=" + token
        + "; Path=" + consentPath + "; Max-Age=" + maxAge.toSeconds() + "; HttpOnly; SameSite=Strict"
        + ("https".equals(keys.issuer().getScheme()) ? "; Secure" : "");
  }

  /// The page on which a user is asked to allow a client of a Client ID Metadata Document whose host isn't trusted, as
  /// anyone can publish a document: it shows the host of the client id, which is all that tells who the client is, and
  /// the name the document gives the client, if any, draft-ietf-oauth-client-id-metadata-document section 8.5, and warns
  /// of a redirect to the user's own machine, which any program there may be. Its answer is sent with a token, which is
  /// also in a cookie, so that it is answered in this browser only. It may not be framed by other sites, so that a user
  /// can't be tricked into allowing the client.
  private HttpResponse<byte[]> consentPage(String authorization, JsonNode consent, String token) {
    String host = consent.get("host").asString();
    String name = consent.has("client_name") ? consent.get("client_name").asString() : null;
    String client = name != null ?
        "<strong><bdi>%s</bdi></strong>, an application at <strong>%s</strong>,".formatted(html(name), html(host)) :
        "An application at <strong>%s</strong>".formatted(html(host));
    String loopback = consent.get("loopback").asBoolean() ?
        "<p class=\"warning\">You will be sent back to a program on this computer, which may be any program on it. Continue only if you started signing in from a program you trust.</p>\n" :
        "";
    String page = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Allow the application?</title>
        <style>
        body { font-family: system-ui, sans-serif; max-width: 28rem; margin: 4rem auto; padding: 0 1rem; }
        .warning { padding: 0.75rem 1rem; border-left: 0.25rem solid #c60; background: #fff4e5; }
        button { margin: 0.5rem 0.5rem 0 0; padding: 0.75rem 1.5rem; border: 1px solid #888; border-radius: 0.5rem; font: inherit; cursor: pointer; }
        </style>
        </head>
        <body>
        <h1>Allow the application?</h1>
        <p>%s wants you to sign in to it.</p>
        <p>Its name is the one it gives itself: only the address <strong>%s</strong> tells who it is. Continue only if you trust it.</p>
        %s<form method="post" action="%s">
        <input type="hidden" name="authorization" value="%s">
        <input type="hidden" name="token" value="%s">
        <button type="submit" name="decision" value="allow">Continue</button>
        <button type="submit" name="decision" value="deny">Cancel</button>
        </form>
        </body>
        </html>
        """.formatted(client, html(host), loopback, html(keys.issuer() + consentPath), html(authorization), html(token));
    var headers = noCache.plus("Content-Type", "text/html;charset=UTF-8")
        .with("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        .with("X-Frame-Options", "DENY")
        .with("Set-Cookie", consentCookie(authorization, token, signInLifetime));
    return new HttpResponse<>(200, "OK", headers, page.getBytes(UTF_8));
  }

  /// The refusal of a return from the upstream provider which isn't to an authorization, or is in another browser than
  /// the sign-in was started in, or to the callback of another provider than the sign-in was started with, or null
  ///
  /// @param upstream the id of the upstream provider of the callback, or null for the only one
  private static HttpResponse<byte[]> callbackRefusal(HttpRequest<byte[]> request, String upstream) {
    Map<String, String> query;
    try {
      query = query(request);
    } catch (IllegalArgumentException e) {
      return errorPage("The response of the identity provider is invalid");
    }
    String authorization = query.get("state");
    try {
      UUID.fromString(authorization != null ? authorization : "");
    } catch (IllegalArgumentException e) {
      return errorPage("The response of the identity provider is invalid");
    }
    if (Cookies.value(request, cookieName(upstream, authorization)) == null)
      return errorPage("The sign-in has expired, or was started in another browser. Please sign in again.");
    return null;
  }

  /// The return of the user from the upstream provider of the callback
  Validated<Authorizations.Callback> callback(HttpRequest<byte[]> request) {
    Map<String, String> query = query(request);
    String authorization = query.get("state");
    String upstream = callbackUpstream(request.uri().getPath()).orElseThrow().id();
    return valid(new Authorizations.Callback(
        upstream,
        UUID.fromString(authorization),
        query.get("code"),
        query.get("error"),
        Cookies.value(request, cookieName(upstream, authorization))
    ));
  }

  /// The redirect of the user to the client with the code, or the error page, and the cookie of the sign-in cleared
  HttpResponse<byte[]> callbackResponse(TransitionContext<Reply> c) {
    HttpResponse<byte[]> response = Inbox.reply(c);
    HttpResponse<byte[]> answer = response.statusCode() == 302 ? redirect(response) : errorPage(response);
    HttpRequest<byte[]> callback = c.log().oneIfExists(HttpInbox.RequestAccepted)
        .map(accepted -> accepted.t1())
        .orElseThrow(() -> new IllegalStateException("The callback of the response is not in the session"));
    String upstream = callbackUpstream(callback.uri().getPath()).orElseThrow().id();
    return withHeader(answer, "Set-Cookie", cookie(cookieName(upstream, query(callback).get("state")), "", Duration.ZERO, callback.uri().getPath()));
  }

  private static Map<String, String> query(HttpRequest<byte[]> request) {
    return Form.parse(request.uri().getRawQuery());
  }

  /// Authorizes a request to the UserInfo endpoint of OpenID Connect Core section 5.3 for the `jti` of its access
  /// token, a bearer token or one bound by DPoP with its proof, which must have the scope `openid`
  Authorization<Refused> userInfoAuthorization(HttpRequest<byte[]> request, String tokenId) {
    return HttpInbox.<String>accessToken(keys::verifyForIdentityProvider, proofs(), realm(), (token, _) -> Keys.tokenId(token), "openid")
        .apply(request, tokenId);
  }

  /// The realm of the challenges of RFC 6750, RFC 9449 and HTTP Basic, the issuer
  private String realm() {
    return keys.issuer().toString();
  }

  /// The refusal of RFC 6750 section 3 and RFC 9449 section 7.1 of a request without an access token, or null if it
  /// has one, which the authorizer of its inbox request verifies. A token is found as the authorizer finds it, so that
  /// the two agree on whether a request has one.
  private HttpResponse<byte[]> withoutToken(HttpRequest<byte[]> request) {
    // Several Authorization headers are an invalid request, RFC 6750 section 3.1, answered with the challenges of
    // both schemes, as the authorizer does
    if (request.headerValues("Authorization").size() > 1) {
      String description = "Several Authorization headers";
      String challenges = bearerChallenge("invalid_request", description, null) + ", " + HttpInbox.dpopChallenge(realm(), "invalid_request", description);
      return new HttpResponse<>(400, "Bad Request", Headers.of("WWW-Authenticate", challenges), null);
    }
    if (PresentedToken.of(request).isPresent())
      return null;
    return new HttpResponse<>(401, "Unauthorized", Headers.of("WWW-Authenticate", bearerChallenge(null, null, null) + ", " + HttpInbox.dpopChallenge(realm(), null, null)), null);
  }

  /// The `jti` of the access token of a UserInfo request, the entity id of the token request which issued it, or null
  /// if it has none. The authorizer verifies the token.
  static Validated<String> tokenId(HttpRequest<byte[]> request) {
    return valid(PresentedToken.of(request).flatMap(token -> Keys.tokenId(token.token())).orElse(null));
  }

  /// The UserInfo response, or the refusal of a token which is not one of a user, e.g. of the client credentials grant,
  /// with the challenge of the scheme of the token: DPoP for a token bound to a key, which is only accepted with DPoP
  HttpResponse<byte[]> userInfoResponse(TransitionContext<Reply> c) {
    HttpResponse<byte[]> response = Inbox.reply(c);
    if (response.statusCode() == 200)
      return new HttpResponse<>(200, "OK", noStore(response.headers()), response.body());
    String description = "The access token is not one of a user";
    if (!"DPoP".equals(c.input().tokenType()))
      return bearerError(401, "invalid_token", description, null);
    return new HttpResponse<>(401, "Unauthorized", Headers.of("WWW-Authenticate", HttpInbox.dpopChallenge(realm(), "invalid_token", description)), null);
  }

  /// The client id and secret of a Basic Authorization header, which are form-urlencoded, RFC 6749 section 2.3.1
  private static Optional<Credentials.Basic> basicCredentials(String authorization) {
    if (authorization == null || !authorization.regionMatches(true, 0, "Basic ", 0, 6))
      return Optional.empty();
    try {
      String decoded = new String(Base64.getDecoder().decode(authorization.substring(6).trim()), UTF_8);
      int colon = decoded.indexOf(':');
      if (colon < 0)
        return Optional.empty();
      String clientId = Form.decode(decoded.substring(0, colon));
      String secret = Form.decode(decoded.substring(colon + 1));
      if (clientId.isEmpty() || secret.isEmpty())
        return Optional.empty();
      return Optional.of(new Credentials.Basic(clientId, secret));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  private static HttpResponse<byte[]> get(HttpRequest<byte[]> request, Supplier<HttpResponse<byte[]>> response) {
    return request.method() == Method.GET ? response.get() : methodNotAllowed("GET");
  }

  /// The redirect of the user to the client, which the state machine has made, with the code if the user signed in
  private static HttpResponse<byte[]> redirect(HttpResponse<byte[]> response) {
    var redirect = DataType.objectMapper.readValue(response.body(), Redirect.class);
    String uri = redirect.redirectUri();
    var headers = noCache.plus("Location", uri + (uri.contains("?") ? "&" : "?") + Form.encode(redirect.parameters()));
    return new HttpResponse<>(302, "Found", headers, null);
  }

  /// A page for the user, when the client can't be redirected to, from the error response of the state machine
  private static HttpResponse<byte[]> errorPage(HttpResponse<byte[]> response) {
    String description = null;
    try {
      var body = DataType.objectMapper.readTree(response.body());
      if (body != null && body.get("error_description") != null && body.get("error_description").isString())
        description = body.get("error_description").asString();
    } catch (RuntimeException e) {
      // Not an error response of the identity provider, e.g. of an unknown or used authorization
    }
    return errorPage(description != null ? description : "The sign-in request is invalid or has already been used");
  }

  private static HttpResponse<byte[]> errorPage(String description) {
    var headers = noCache.plus("Content-Type", "text/plain;charset=UTF-8");
    return new HttpResponse<>(400, "Bad Request", headers, ("Sign-in failed: " + description + "\n").getBytes(UTF_8));
  }

  /// The name of the cookie with the secret of a sign-in with an upstream provider: `idp_authorization_<id>_<authorization>`,
  /// or `idp_authorization_<authorization>` for the only provider, whose id is null, as before there could be several.
  /// The callback of a provider reads only the cookie named after it, so a sign-in started with one provider can't be
  /// completed at the callback of another, even by a cookie the browser sends to both, such as one of `Path=/callback`.
  static String cookieName(String upstream, String authorization) {
    return cookiePrefix + (upstream != null ? upstream + "_" : "") + authorization;
  }

  /// The cookie with the secret of a sign-in, only sent to the callback of the upstream provider chosen. It is sent
  /// with the redirect from the upstream provider, which is a top-level navigation, with SameSite=Lax.
  private String cookie(String name, String secret, Duration maxAge, String path) {
    return name + "=" + secret
        + "; Path=" + path + "; Max-Age=" + maxAge.toSeconds() + "; HttpOnly; SameSite=Lax"
        + ("https".equals(keys.issuer().getScheme()) ? "; Secure" : "");
  }

  /// The page on which a user chooses one of several upstream providers to sign in with, with a button for each, which
  /// sends the authorization request again with the provider as `idp_hint`. It is not stored, as the request is not
  /// yet one of a provider, and it may not be framed by other sites, so that a user can't be tricked into choosing.
  private HttpResponse<byte[]> chooser(HttpRequest<byte[]> request) {
    String query = request.uri().getRawQuery();
    var buttons = new StringBuilder();
    for (Upstream upstream : upstreams) {
      String href = keys.issuer() + "/authorize?" + query + "&idp_hint=" + upstream.id();
      buttons.append("<li><a href=\"").append(html(href)).append("\">").append(html(upstream.name())).append("</a></li>\n");
    }
    String page = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Sign in</title>
        <style>
        body { font-family: system-ui, sans-serif; max-width: 24rem; margin: 4rem auto; padding: 0 1rem; }
        ul { list-style: none; padding: 0; }
        a { display: block; margin: 0.5rem 0; padding: 0.75rem 1rem; border: 1px solid #888; border-radius: 0.5rem; color: inherit; text-decoration: none; text-align: center; }
        a:hover, a:focus { background: #eee; }
        </style>
        </head>
        <body>
        <h1>Sign in with</h1>
        <ul>
        %s</ul>
        </body>
        </html>
        """.formatted(buttons);
    var headers = noCache.plus("Content-Type", "text/html;charset=UTF-8")
        .with("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        .with("X-Frame-Options", "DENY");
    return new HttpResponse<>(200, "OK", headers, page.getBytes(UTF_8));
  }

  /// The text escaped for HTML, in an element or a quoted attribute
  private static String html(String text) {
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
  }

  private static HttpResponse<byte[]> methodNotAllowed(String allowed) {
    return new HttpResponse<>(405, "Method Not Allowed", Headers.of("Allow", allowed), null);
  }

  private String basicChallenge() {
    return "Basic realm=\"" + keys.issuer() + "\", charset=\"UTF-8\"";
  }

  /// The error response of RFC 6750 section 3
  ///
  /// @param scope the scope required, for insufficient_scope
  private HttpResponse<byte[]> bearerError(int status, String error, String description, String scope) {
    String reason = switch (status) {
      case 400 -> "Bad Request";
      case 401 -> "Unauthorized";
      default -> "Forbidden";
    };
    return new HttpResponse<>(status, reason, Headers.of("WWW-Authenticate", bearerChallenge(error, description, scope)), null);
  }

  private String bearerChallenge(String error, String description, String scope) {
    return HttpInbox.bearerChallenge(realm(), error, description, scope);
  }

  /// The headers with those of a JSON response kept out of caches
  private static Headers noStore(Headers headers) {
    var builder = Headers.builder().add(headers).set("Content-Type", "application/json;charset=UTF-8");
    noCache.forEach(builder::set);
    return builder.build();
  }

  private static HttpResponse<byte[]> withHeader(HttpResponse<byte[]> response, String name, String value) {
    return new HttpResponse<>(response.statusCode(), response.reasonPhrase(), response.headers().with(name, value), response.body());
  }

  private static HttpResponse<byte[]> response(int status, String reason, String contentType, String body) {
    return new HttpResponse<>(
        status,
        reason,
        contentType != null ? Headers.of("Content-Type", contentType) : Headers.of(),
        body != null ? body.getBytes(UTF_8) : null
    );
  }

  /// The authorization server metadata of RFC 8414, which is also the provider metadata of OpenID Connect Discovery
  /// section 3 if users can sign in
  ///
  /// @param metadataDocuments whether clients may be identified by Client ID Metadata Documents
  private static String metadata(Keys keys, boolean signIn, boolean metadataDocuments) {
    String issuer = keys.issuer().toString();
    var metadata = new LinkedHashMap<String, Object>();
    metadata.put("issuer", issuer);
    if (signIn)
      metadata.put("authorization_endpoint", issuer + "/authorize");
    metadata.put("token_endpoint", issuer + "/token");
    if (signIn)
      metadata.put("userinfo_endpoint", issuer + "/userinfo");
    metadata.put("jwks_uri", issuer + "/.well-known/jwks.json");
    metadata.put("dpop_signing_alg_values_supported", DPoPProofs.algorithms);
    metadata.put("registration_endpoint", issuer + "/clients");
    if (signIn) {
      metadata.put("scopes_supported", Authorizations.SupportedScopes);
      metadata.put("response_types_supported", List.of("code"));
      metadata.put("response_modes_supported", List.of("query"));
      metadata.put("grant_types_supported", List.of(Clients.AuthorizationCode, Clients.RefreshToken, Clients.ClientCredentials, Clients.TokenExchange));
      metadata.put("subject_types_supported", List.of("public"));
      metadata.put("id_token_signing_alg_values_supported", List.of("RS256"));
      metadata.put("token_endpoint_auth_methods_supported", Clients.tokenEndpointAuthMethods);
      metadata.put("token_endpoint_auth_signing_alg_values_supported", Clients.assertionSigningAlgorithms);
      metadata.put("code_challenge_methods_supported", List.of("S256"));
      metadata.put("claims_supported", List.of("iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "name"));
      metadata.put("request_parameter_supported", false);
      metadata.put("request_uri_parameter_supported", false);
      if (metadataDocuments)
        metadata.put("client_id_metadata_document_supported", true);
    } else {
      metadata.put("grant_types_supported", List.of(Clients.ClientCredentials, Clients.TokenExchange));
      // A public client only signs users in
      metadata.put("token_endpoint_auth_methods_supported", Clients.tokenEndpointAuthMethods.stream().filter(m -> !m.equals(Clients.None)).toList());
      metadata.put("token_endpoint_auth_signing_alg_values_supported", Clients.assertionSigningAlgorithms);
      metadata.put("response_types_supported", List.of());
    }
    return DataType.objectMapper.writeValueAsString(metadata);
  }

}
