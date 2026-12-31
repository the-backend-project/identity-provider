package com.github.thxmasj.backend.identityprovider;

import static com.github.thxmasj.backend.core.EntityType.Begin;
import static com.github.thxmasj.backend.core.EntitySelector.CreationMode.CreateIfNotExists;
import static com.github.thxmasj.backend.core.EntitySelector.entityId;
import static com.github.thxmasj.backend.core.EntitySelector.entityIdFromSession;
import static com.github.thxmasj.backend.core.EntitySelector.idEvent;
import static com.github.thxmasj.backend.core.EntitySelector.newEntityId;
import static com.github.thxmasj.backend.core.TransitionModelBuilder.WithEvent.onEvent;
import static com.github.thxmasj.backend.core.Tuples.tuple;
import static com.github.thxmasj.backend.http.inbox.HttpInbox.Request;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityId;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.IdEntityType;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.StateMachine.ProcessResult;
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.http.inbox.Resources;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.Set;
import java.util.regex.Pattern;

/// The clients of the identity provider. A client is registered by a client with the registration scope, and is
/// identified by its unique client id. A client may have a subject, which is the `sub` of its tokens instead of its
/// client id, for services which identify their callers by values a client id can't hold, e.g. URLs.
///
/// A client has the grant types it may use: the client credentials grant, to get tokens for itself, the
/// authorization code grant, to sign users in with OpenID Connect at the redirect URIs it has registered, and the token
/// exchange grant of RFC 8693, to exchange the tokens sent to it for tokens for the targets it has registered: services
/// named by their resources, which needn't be clients, or clients named by their client ids or resources. A client of
/// the authorization code grant may also have the refresh token grant, to renew the tokens of the users signed in
/// without sending them through the sign-in again.
///
/// A client which is also a service that receives tokens may have a resource, a unique absolute URI, as the resource
/// indicators of RFC 8707 name it. A token for a client, its target, has the resource of the client as its `aud`, or
/// its client id if it has none. A client may have a default resource, the resource of a client, which its tokens are
/// for when it names none, as most clients of OAuth don't. A token for no resource is for the identity provider itself,
/// and has no `aud`.
///
/// A client authenticates to the token endpoint with the method it is registered with: with its secret by HTTP Basic,
/// `client_secret_basic`, or with a JWT signed with its private key, `private_key_jwt`, whose public keys it registers
/// instead of getting a secret. A public client, `none`, such as a native app or an MCP client, which can't keep a
/// secret, has neither, and only signs users in, by the authorization code grant with PKCE, and refreshes their tokens
/// if it has the refresh token grant. A client may have claims of
/// its own, which go into the access tokens of its client credentials grant, e.g. the organisation behind it.
///
/// Every registration request is an entity of its own, which records who requested what, and whether the client id
/// was taken. Only accepted requests create a client.
public interface Clients {

  /// The scope allowing a client to register clients
  String RegistrationScope = "client-registration";

  EntityType Client = EntityType.of("Client", UUID.fromString("0f6d1c52-2b8e-4f3a-9d71-5a4c8e2b1f06"), Clients::clientTransitions);
  EntityType ClientRegistration = EntityType.of("Client registration", UUID.fromString("7b3e9a14-6c0d-4e85-a2f9-1d8c5b7e3a40"), Clients::registrationTransitions);

  enum States implements State {
    Registered,
    Accepted,
    Rejected
  }

  String ClientCredentials = "client_credentials";
  String AuthorizationCode = "authorization_code";
  /// The token exchange grant of RFC 8693
  String TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
  /// The refresh token grant of RFC 6749 section 6, for a client of the authorization code grant, whose code redemptions
  /// then get refresh tokens too
  String RefreshToken = "refresh_token";
  List<String> grantTypes = List.of(ClientCredentials, AuthorizationCode, TokenExchange, RefreshToken);

  /// The client authenticates with its secret by HTTP Basic, RFC 6749 section 2.3.1
  String ClientSecretBasic = "client_secret_basic";
  /// The client authenticates with a JWT signed with its private key, RFC 7523 section 2.2
  String PrivateKeyJwt = "private_key_jwt";
  /// The client is public: it has no credentials, and names itself by `client_id` in the form, RFC 6749 section 2.1 and
  /// RFC 7591 section 2. It may only use the authorization code grant, with PKCE, and the refresh token grant, as a token
  /// of its own would be anyone's who knows its client id.
  String None = "none";
  List<String> tokenEndpointAuthMethods = List.of(ClientSecretBasic, PrivateKeyJwt, None);

  /// @param subject      the `sub` of the client's tokens, or null for its client id
  /// @param secretHash   the hash of the client's secret. The secret itself is never seen by the state machine.
  /// @param registeredBy the client id of the client which registered the client
  /// @param grantTypes   the grant types the client may use. Clients registered before there was a choice have the
  ///                     client credentials grant.
  /// @param redirectUris the URIs users may be redirected to with an authorization code, see [#redirectsTo(String)]
  /// @param tokenEndpointAuthMethod how the client authenticates, [#ClientSecretBasic], [#PrivateKeyJwt] or, for a public
  ///                                client, [#None]. Clients registered before there was a choice have a secret.
  /// @param jwks         the JWK set of the public keys of a client of [#PrivateKeyJwt], or null for a client with a
  ///                     secret, which has a secret hash instead, or a public client, which has neither
  /// @param claims       the claims of the client, which go into the access tokens of its client credentials grant
  /// @param dpopBoundAccessTokens whether the client always gets access tokens bound to its key by DPoP, RFC 9449
  ///                              section 5.2, so that its token requests without a DPoP proof are refused
  /// @param resource     the resource of the client, a unique absolute URI, which is the `aud` of the tokens for it, or
  ///                     null for its client id
  /// @param tokenExchangeTargets the targets the client may exchange tokens for, by resources, which needn't be those of
  ///                             clients, or by the client ids of clients, none
  ///                             without the token exchange grant
  /// @param defaultResource the resource of a client, which the tokens of the client are for when its token request or
  ///                        authorization request names none, or null for none. Clients registered before there was one
  ///                        have none.
  /// @param clientName   the `client_name` of a client of a Client ID Metadata Document, which the consent page shows, or
  ///                     null
  /// @param expiresAt    when the Client ID Metadata Document of a client of one is to be fetched again, in seconds since
  ///                     the epoch, or null for a registered client
  record Registration(
      String clientId,
      String subject,
      String secretHash,
      List<String> scopes,
      String registeredBy,
      List<String> grantTypes,
      List<String> redirectUris,
      String tokenEndpointAuthMethod,
      String jwks,
      Map<String, Object> claims,
      boolean dpopBoundAccessTokens,
      String resource,
      List<String> tokenExchangeTargets,
      String defaultResource,
      String clientName,
      Long expiresAt
  ) {

    public Registration {
      grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of(ClientCredentials);
      redirectUris = redirectUris != null ? List.copyOf(redirectUris) : List.of();
      tokenEndpointAuthMethod = tokenEndpointAuthMethod != null ? tokenEndpointAuthMethod : ClientSecretBasic;
      // Kept in order, as they are given back in the registration response, which Map.copyOf would lose
      claims = Collections.unmodifiableMap(claims != null ? new LinkedHashMap<>(claims) : new LinkedHashMap<>());
      tokenExchangeTargets = tokenExchangeTargets != null ? List.copyOf(tokenExchangeTargets) : List.of();
    }

    /// The registration without the hash of the client's secret, for the event of a registration refused as its client
    /// id is this client's
    Registration withoutSecretHash() {
      return new Registration(clientId, subject, null, scopes, registeredBy, grantTypes, redirectUris, tokenEndpointAuthMethod, jwks, claims, dpopBoundAccessTokens, resource, tokenExchangeTargets, defaultResource, clientName, expiresAt);
    }

    /// The registration on behalf of the client
    public Registration registeredBy(String clientId) {
      return new Registration(clientId(), subject, secretHash, scopes, clientId, grantTypes, redirectUris, tokenEndpointAuthMethod, jwks, claims, dpopBoundAccessTokens, resource, tokenExchangeTargets, defaultResource, clientName, expiresAt);
    }

    /// The `sub` of the client's tokens: its subject, or its client id if it has none
    String tokenSubject() {
      return subject != null ? subject : clientId;
    }

    /// The `aud` of the tokens for the client: its resource, or its client id if it has none
    String audience() {
      return resource != null ? resource : clientId;
    }

    /// Whether the target is the client, named by its resource or its client id
    boolean isNamedBy(String target) {
      return target.equals(clientId) || target.equals(resource);
    }

    /// Whether the client is public, of [#None], with no credentials
    boolean isPublic() {
      return tokenEndpointAuthMethod.equals(None);
    }

    /// Whether users may be redirected to the URI: one of the redirect URIs of the client, compared exactly, or, for a
    /// public client, a native app, one of its `http` redirect URIs of a loopback IP literal with another port, RFC 8252
    /// section 7.3
    boolean redirectsTo(String redirectUri) {
      return redirectUris.contains(redirectUri) || isPublic() && redirectUris.stream().anyMatch(registered -> isLoopbackMatch(registered, redirectUri));
    }

  }

  EventType<String, String> ClientIdClaimed = EventType.of(
      "Client id claimed",
      UUID.fromString("c4a1e8f2-93b7-4d06-8e5a-2f7b1c9d4e63"),
      DataType.string()
  );
  /// The resource of a client, which is unique like its client id, and identifies it as the target of a token
  EventType<String, String> ResourceClaimed = EventType.of(
      "Resource claimed",
      UUID.fromString("9f3c6a2e-5d81-4b7a-a0e4-3c8b1d6f2e95"),
      DataType.string()
  );
  IdEntityType ClientIds = IdEntityType.of("ClientIds", UUID.fromString("5e8b2d7a-1f4c-4a93-b6e0-8c3d9f2a7b15"), ClientIdClaimed, ResourceClaimed);

  /// The registration of a client of a Client ID Metadata Document, made from the document fetched at its client id,
  /// the first time or again, as its cached copy expired. The client is created with the first, and its client id
  /// claimed, so that the token endpoint finds it as it finds a registered client.
  EventType<Registration, Registration> ClientDocumentCached = EventType.of(
      "Client document cached",
      UUID.fromString("b7e2d9a4-3c18-4f65-8a0e-5d1c7b3f9e26"),
      DataType.json(Registration.class)
  );
  EventType<Registration, Registration> ClientRegistered = EventType.of(
      "Client registered",
      UUID.fromString("a9d4f1c7-3e62-4b8a-9f05-6c2e8d1b4a37"),
      DataType.json(Registration.class)
  );
  EventType.NotStored<Void, Registration> ClientLookedUp = EventType.notStored(
      "Client looked up",
      UUID.fromString("e2b7c9a4-58d1-4f6e-a3b0-9d4c1e7f2a86"),
      DataType.none(),
      DataType.json(Registration.class)
  );

  /// A registration requested, with the secret generated for the client, which is only in the session: the
  /// registration has its hash, and the response the secret, which the event log masks
  ///
  /// @param secret the secret of the client, or null if the registrar gave the hash of a secret of its own, e.g. of a
  ///               bootstrapped or imported client
  record RegistrationRequest(Registration registration, String secret) {

    /// The registration on behalf of the client, the subject its access token is authorized for
    public RegistrationRequest registeredBy(String clientId) {
      return new RegistrationRequest(registration.registeredBy(clientId), secret);
    }

  }

  EventType<RegistrationRequest, Void> RegistrationRequested = EventType.of(
      "Registration requested",
      UUID.fromString("3c9f6e1b-7a24-4d58-b1e3-0f5a8c2d6e94"),
      DataType.json(RegistrationRequest.class),
      DataType.none()
  );
  EventType<Tuple2<RegistrationRequest, EntityId>, Registration> RegistrationAccepted = EventType.of(
      "Registration accepted",
      UUID.fromString("8d2a5f7c-4b91-4e36-a0c8-1e7f3b9d5a24"),
      DataType.unknown(),
      DataType.json(Registration.class)
  );
  /// A registration rejected as its client id is another client's, with that client's registration, so that the
  /// import can tell whether a client registered before is registered as it is configured
  EventType<TakenClientId, TakenClientId> ClientIdTaken = EventType.of(
      "Client id taken",
      UUID.fromString("1a7e4c9d-2f63-4b05-8e9a-6d3c0b8f1e73"),
      DataType.json(TakenClientId.class)
  );
  /// A registration rejected as its resource is the resource of another client
  EventType<Registration, Registration> ResourceTaken = EventType.of(
      "Resource taken",
      UUID.fromString("e5a8c1f7-2b9d-4e63-8a0f-6d4c2b7e9f13"),
      DataType.json(Registration.class)
  );
  /// A registration with a resource, which is checked before its client id is claimed, so that a resource taken
  /// doesn't take the client id. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple2<RegistrationRequest, EntityId>, Void> ResourceRegistrationRequested = EventType.of(
      "Resource registration requested",
      UUID.fromString("3b7e0d4a-8c25-4f91-b6a3-1e9d5c2f7a48"),
      DataType.unknown(),
      DataType.none()
  );
  /// A registration whose client id or resource is taken, which looks up the client that has its client id, for its
  /// resource. Never stored, as it chooses the transition of the outcome.
  EventType<Registration, Void> TakenClientIdLookUpRequested = EventType.of(
      "Taken client id look-up requested",
      UUID.fromString("6d1a8e3f-2c47-4b9e-a5f0-7e3b9c1d2a86"),
      DataType.unknown(),
      DataType.none()
  );
  /// A registration whose client id is to be claimed. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple2<RegistrationRequest, EntityId>, Void> ClientIdClaimRequested = EventType.of(
      "Client id claim requested",
      UUID.fromString("c2d9f6a1-4e73-4b08-9a5c-7f1e3b8d6a20"),
      DataType.unknown(),
      DataType.none()
  );
  /// A registration whose client id is claimed, and whose resource is to be claimed. Never stored, as it chooses the
  /// transition of the outcome.
  EventType<Tuple2<RegistrationRequest, EntityId>, Void> ResourceClaimRequested = EventType.of(
      "Resource claim requested",
      UUID.fromString("7a1f4c8e-0b36-4d95-8e2a-5c9b3d7f1e64"),
      DataType.unknown(),
      DataType.none()
  );

  Pattern clientIdPattern = Pattern.compile("[A-Za-z0-9._~-]{1,100}");

  /// Client ids are restricted to characters which need no encoding anywhere, e.g. in a URL or a Basic credential
  static boolean isValidClientId(String clientId) {
    return clientId != null && clientIdPattern.matcher(clientId).matches();
  }

  int maxMetadataDocumentClientIdLength = 1000;

  /// Whether the client id is the URL of a Client ID Metadata Document, draft-ietf-oauth-client-id-metadata-document
  /// section 3: an `https` URL with a path, without dot segments, a fragment, a user name, a password or a query, of
  /// ASCII characters. It is never a client id of a registered client, which can't have a colon, so the two kinds
  /// don't clash.
  static boolean isMetadataDocumentClientId(String clientId) {
    if (clientId == null || clientId.length() > maxMetadataDocumentClientIdLength || !clientId.startsWith("https://")
        || clientId.chars().anyMatch(c -> c <= ' ' || c >= 127))
      return false;
    URI uri;
    try {
      uri = new URI(clientId);
    } catch (URISyntaxException e) {
      return false;
    }
    String path = uri.getPath();
    return uri.getHost() != null
        && uri.getRawUserInfo() == null
        && uri.getRawQuery() == null
        && uri.getRawFragment() == null
        && path != null && path.length() > 1
        && List.of(path.split("/", -1)).stream().noneMatch(segment -> segment.equals(".") || segment.equals(".."));
  }

  int maxSubjectLength = 255;

  /// Subjects can be any text, e.g. a URL or a URN, but not blank, too long or with control characters
  static boolean isValidSubject(String subject) {
    return subject != null
        && !subject.isBlank()
        && subject.length() <= maxSubjectLength
        && subject.codePoints().noneMatch(Character::isISOControl);
  }

  int maxResourceLength = 1000;

  /// A resource is an absolute URI without a fragment, RFC 8707 section 2, of ASCII characters, so that it fits an id.
  /// It is never a client id, which can't have a colon. Its normalized form must be one too, so that the resource a
  /// client registers, and the `aud` of its tokens, can be asked for again: `x:/` is not, as its normalized form `x:`
  /// is no URI.
  static boolean isValidResource(String value) {
    return isAbsoluteUri(value) && isAbsoluteUri(Resources.normalized(value));
  }

  private static boolean isAbsoluteUri(String value) {
    if (value == null || value.isEmpty() || value.length() > maxResourceLength || value.chars().anyMatch(c -> c <= ' ' || c >= 127))
      return false;
    try {
      URI uri = new URI(value);
      return uri.isAbsolute() && uri.getRawFragment() == null;
    } catch (URISyntaxException e) {
      return false;
    }
  }

  /// Whether the target names a client the way a target can: by its client id or its resource
  static boolean isValidTarget(String target) {
    return isValidClientId(target) || isValidResource(target);
  }

  /// A target as it is registered and looked up: a client id as it is, and a resource in the normalized form of
  /// [Resources#normalized(String)], which services compare the `aud` of their tokens in, so that a resource names the
  /// same client however a client of the service writes it. Anything else, which is not a resource, is as it is too, to
  /// be refused as it is.
  static String normalized(String target) {
    return isValidResource(target) ? Resources.normalized(target) : target;
  }

  int maxRedirectUriLength = 2000;

  /// A redirect URI is an absolute https URI without a fragment, RFC 6749 section 3.1.2. Plain http is allowed only to
  /// the local host, for development.
  static boolean isValidRedirectUri(String value) {
    if (value == null || value.isEmpty() || value.length() > maxRedirectUriLength)
      return false;
    URI uri;
    try {
      uri = new URI(value);
    } catch (URISyntaxException e) {
      return false;
    }
    if (uri.getHost() == null || uri.getRawFragment() != null || uri.getRawUserInfo() != null)
      return false;
    return "https".equals(uri.getScheme())
        || "http".equals(uri.getScheme()) && List.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost());
  }

  /// The loopback IP literals of an `http` redirect URI whose port may vary, RFC 8252 section 7.3. Not `localhost`,
  /// which may resolve to another address, section 8.3.
  List<String> loopbackHosts = List.of("127.0.0.1", "[::1]");

  /// Whether the redirect URI is an `http` URI of the local host, which redirects the user to a program on the user's
  /// own machine
  static boolean isLoopbackRedirectUri(String redirectUri) {
    if (!isValidRedirectUri(redirectUri))
      return false;
    URI uri = URI.create(redirectUri);
    return "http".equals(uri.getScheme());
  }

  /// Whether the redirect URI of an authorization request is the registered one with another port, or none: an `http`
  /// URI of a loopback IP literal, with the same host, path and query, as a native app listens on a port the operating
  /// system gives it when it starts, RFC 8252 section 7.3 and OAuth 2.1
  private static boolean isLoopbackMatch(String registered, String requested) {
    if (!isValidRedirectUri(requested))
      return false;
    URI a = URI.create(registered);
    URI b = URI.create(requested);
    return "http".equals(a.getScheme())
        && "http".equals(b.getScheme())
        && loopbackHosts.contains(a.getHost())
        && a.getHost().equals(b.getHost())
        && Objects.equals(a.getRawPath(), b.getRawPath())
        && Objects.equals(a.getRawQuery(), b.getRawQuery());
  }

  /// The grant types, redirect URIs and token exchange targets of a registration: the authorization code grant requires
  /// redirect URIs, and redirect URIs are only for the authorization code grant, as targets are for the token exchange
  /// grant, which requires them. The refresh token grant refreshes the tokens of a code redemption, so it is for a client
  /// of the authorization code grant only.
  ///
  /// @return why they are invalid, or null if they are valid
  static String invalidGrant(List<String> grantTypes, List<String> redirectUris, List<String> tokenExchangeTargets) {
    if (grantTypes.isEmpty() || !Clients.grantTypes.containsAll(grantTypes))
      return "grant_types must be one or more of " + String.join(", ", Clients.grantTypes);
    if (redirectUris.stream().anyMatch(uri -> !isValidRedirectUri(uri)))
      return "redirect_uris must be absolute https URIs without fragments, or http URIs of the local host, of at most " + maxRedirectUriLength + " characters";
    if (grantTypes.contains(AuthorizationCode) && redirectUris.isEmpty())
      return "redirect_uris are required for the authorization_code grant";
    if (!grantTypes.contains(AuthorizationCode) && !redirectUris.isEmpty())
      return "redirect_uris are only for the authorization_code grant";
    if (grantTypes.contains(RefreshToken) && !grantTypes.contains(AuthorizationCode))
      return "the refresh_token grant is only for a client of the authorization_code grant";
    if (tokenExchangeTargets.stream().anyMatch(target -> !isValidTarget(target)))
      return "token_exchange_targets must be client ids or absolute URIs without fragments, of at most " + maxResourceLength + " characters";
    if (grantTypes.contains(TokenExchange) && tokenExchangeTargets.isEmpty())
      return "token_exchange_targets are required for the " + TokenExchange + " grant";
    if (!grantTypes.contains(TokenExchange) && !tokenExchangeTargets.isEmpty())
      return "token_exchange_targets are only for the " + TokenExchange + " grant";
    return null;
  }

  /// The grant types, scopes and claims of a public client, of [#None]: the authorization code grant, with or without the
  /// refresh token grant, as a token of the client credentials grant, or a token exchanged, would be anyone's who knows
  /// its client id, and neither
  /// scopes nor claims, as its tokens can't tell the client apart from anyone using its client id, and have the scopes
  /// the sign-in of the user grants only
  ///
  /// @return why they are invalid, or null if they are valid
  static String invalidPublicClient(List<String> grantTypes, List<String> scopes, Map<String, Object> claims) {
    if (!grantTypes.contains(AuthorizationCode) || !List.of(AuthorizationCode, RefreshToken).containsAll(grantTypes))
      return "grant_types of a client of the token_endpoint_auth_method none must be " + AuthorizationCode + ", and " + RefreshToken + " if it likes";
    if (!scopes.isEmpty())
      return "scope is not for a client of the token_endpoint_auth_method none, whose tokens have the scopes the sign-in of the user grants";
    if (!claims.isEmpty())
      return "claims are not for a client of the token_endpoint_auth_method none, whose tokens can't tell it apart from anyone using its client id";
    return null;
  }

  /// The algorithms a client of [#PrivateKeyJwt] may sign its client assertions with
  List<String> assertionSigningAlgorithms = List.of("RS256", "PS256", "ES256");

  /// The public keys a client of [#PrivateKeyJwt] registers, a JWK set of at most 10 public RSA keys of 2048 to 4096
  /// bits or EC keys of the curve P-256, for signing, with unique key ids if there are several
  ///
  /// @param jwks the JWK set as JSON
  /// @return the JWK set with only the public members of the keys, or null if it isn't valid
  static String publicKeys(String jwks) {
    return ClientKeys.validated(jwks);
  }

  /// Claims a client may not have, as the identity provider sets them in its tokens, or they would make a token say
  /// something about how it was issued which isn't so: the registered claims of a JWT, RFC 7519 section 4.1, those of
  /// an access token, RFC 9068 section 2.2, with the authorization claims a service may grant access by, section
  /// 2.2.3.1, `scp`, which some services read as `scope`, and `authorization_details`, RFC 9396, and the confirmation
  /// and actor claims, RFC 7800 and RFC 8693. What a client may do is told by its scopes, which a registrar chooses for it. And the standard claims of a
  /// user, OpenID Connect Core section 5.1, as a token of a client is not one of a user.
  Set<String> reservedClaims = Set.of(
      "iss", "sub", "aud", "exp", "nbf", "iat", "jti",
      "client_id", "scope", "scp", "roles", "groups", "entitlements", "authorization_details",
      "auth_time", "acr", "amr", "cnf", "act", "may_act",
      "nonce", "azp", "at_hash", "c_hash", "sid",
      "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile", "picture",
      "website", "email", "email_verified", "gender", "birthdate", "zoneinfo", "locale", "phone_number",
      "phone_number_verified", "address", "updated_at"
  );

  /// The most bytes the claims of a client may be as JSON in UTF-8, so that its tokens stay a size HTTP headers can
  /// hold
  int maxClaimsLength = 2000;

  /// The claims of a client are a JSON object of claims which are not reserved, of at most [#maxClaimsLength] bytes as
  /// JSON in UTF-8
  ///
  /// @return why they are invalid, or null if they are valid
  static String invalidClaims(Map<String, Object> claims, int jsonBytes) {
    var reserved = claims.keySet().stream().filter(reservedClaims::contains).sorted().toList();
    if (!reserved.isEmpty())
      return "claims may not have the claims the identity provider sets: " + String.join(", ", reserved);
    if (claims.keySet().stream().anyMatch(String::isEmpty))
      return "claims may not have an empty name";
    if (jsonBytes > maxClaimsLength)
      return "claims must be at most " + maxClaimsLength + " bytes as JSON in UTF-8";
    return null;
  }

  private static Map<State, List<TransitionModel<?, ?>>> clientTransitions() {
    return Map.of(
        Begin, List.of(
            onEvent(ClientRegistered).to(States.Registered).assembleInput().output(d -> d),
            onEvent(ClientDocumentCached).to(States.Registered).assembleInput().output(d -> d)
        ),
        States.Registered, List.of(
            // A client of a metadata document is as its document was last fetched
            onEvent(ClientLookedUp).toSelf().assemble((_, log) -> log.lastIfExists(ClientDocumentCached).orElseGet(() -> log.one(ClientRegistered))).output(d -> d),
            onEvent(ClientDocumentCached).toSelf().assembleInput().output(d -> d)
        )
    );
  }

  private static Map<State, List<TransitionModel<?, ?>>> registrationTransitions() {
    return Map.of(
        Begin, List.of(
            // The client gets a new entity id, which its id entity is created with
            onEvent(RegistrationRequested).to(States.Accepted)
                .assemble(c -> tuple(c.input(), EntityId.newId()))
                .when(d -> d.t1().registration().resource() != null).then(resourceChecked(), d -> d)
                .otherwise(clientIdClaimed(), d -> d)
        ),
        States.Accepted, List.of(),
        States.Rejected, List.of()
    );
  }

  /// Checks that the resource of a registration is not taken before its client id is claimed, so that a registration
  /// refused for its resource doesn't take the client id. The resource is claimed once the client id is. A taken
  /// resource looks up the client id too, as a client id taken comes first, see [#takenClientIdLookedUp()].
  private static TransitionModel<Tuple2<RegistrationRequest, EntityId>, Void> resourceChecked() {
    return onEvent(ResourceRegistrationRequested).to(States.Accepted)
        .assembleInput()
        .trigger(ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ResourceClaimed, d.t1().registration().resource()))
        .map(d -> tuple(d.t1(), found(d.t2())))
        .when(d -> d.t2() != null).then(takenClientIdLookedUp(), d -> d.t1().t1().registration())
        .otherwise(clientIdClaimed(), Tuple2::t1);
  }

  private static TransitionModel<Tuple2<RegistrationRequest, EntityId>, Void> clientIdClaimed() {
    return onEvent(ClientIdClaimRequested).to(States.Accepted)
        .assembleInput()
        .trigger(ClientIdClaimed).with(d -> d.t1().registration().clientId()).on(ClientIds).identifiedBy(d -> newEntityId(d.t2()))
        .when(d -> d.t2().isIdExists()).then(takenClientIdLookedUp(), d -> d.t1().t1().registration())
        .when(d -> d.t1().t1().registration().resource() != null).then(resourceClaimed(), Tuple2::t1)
        .otherwise(accepted(), Tuple2::t1);
  }

  /// Claims the resource of a registration, in the id entity of its client id. The resource was free when it was
  /// checked, so it is only taken here by a registration of the same resource at the same time, found as the changes
  /// are stored: triggering an id event reads nothing, and it is found to exist only by the store refusing it. The state
  /// machine then calculates the registration again from the start, as it claimed the client id
  /// before, so the check finds the resource taken, and the client id is not claimed.
  private static TransitionModel<Tuple2<RegistrationRequest, EntityId>, Void> resourceClaimed() {
    return onEvent(ResourceClaimRequested).to(States.Accepted)
        .assembleInput()
        .trigger(ResourceClaimed).with(d -> d.t1().registration().resource()).on(ClientIds).identifiedBy(d -> entityId(d.t2(), CreateIfNotExists))
        .when(d -> d.t2().isIdExists()).then(resourceTaken(), d -> d.t1().t1().registration())
        .otherwise(accepted(), Tuple2::t1);
  }

  /// Looks up the client that has the client id of a registration whose client id or resource is taken, for the
  /// resource it has, which the rejection names. A client id taken comes before a resource taken, so that a client
  /// registered before is told apart by its client id whatever its resource, e.g. by the import of clients whose
  /// resources were swapped in the configuration. Without a client of the client id, the resource was taken.
  private static TransitionModel<Registration, Void> takenClientIdLookedUp() {
    return onEvent(TakenClientIdLookUpRequested).to(States.Accepted)
        .assembleInput()
        .trigger(ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.clientId()))
        .map(d -> tuple(d.t1(), found(d.t2())))
        .when(d -> d.t2() == null && d.t1().resource() != null).then(resourceTaken(), Tuple2::t1)
        .otherwise(clientIdTaken(), d -> new TakenClientId(d.t1(), d.t2() != null ? d.t2().withoutSecretHash() : null));
  }

  /// A registration whose client id is taken
  ///
  /// @param registered the registration of the client that has the client id, without its secret hash, or null if it
  ///                   wasn't found
  record TakenClientId(Registration registration, Registration registered) {

    /// The resource of the client that has the client id, or null if it has none
    String resource() {
      return registered != null ? registered.resource() : null;
    }

  }

  /// The description of the error of a registration whose client id is taken, with the resource of the client that has
  /// it, if any. A resource is no secret, as a client sends it in token requests, and only a registrar sees it.
  ///
  /// @param resource the resource of the client that has the client id, or null if it has none
  static String clientIdTaken(String clientId, String resource) {
    return "Client id " + clientId + " is taken" + (resource != null ? ", by the client of the resource " + resource : "");
  }

  /// The member of the response to a refused registration that names the id that is taken, [#TakenClientIdValue] or
  /// [#TakenResourceValue], for a caller such as the import, which tells a client registered before by it
  String Taken = "taken";
  String TakenClientIdValue = "client_id";
  String TakenResourceValue = "resource";
  /// The member of the response to a registration whose client id is taken with the client that has it: its
  /// `client_id`, and its `resource` and `default_resource` if it has them, named as in its client information response
  /// (RFC 7591 section 3.2.1). Only a registrar sees it. Resources are no secret, as clients send them in token
  /// requests, while the rest of the client, such as its scopes, isn't given away.
  String RegisteredClient = "registered_client";

  private static TransitionModel<TakenClientId, TakenClientId> clientIdTaken() {
    return onEvent(ClientIdTaken).to(States.Rejected)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(409, "invalid_client_metadata", clientIdTaken(d.registration().clientId(), d.resource()), Map.of(
            Taken, TakenClientIdValue,
            RegisteredClient, registeredClient(d.registration().clientId(), d.registered())
        ))).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  private static Map<String, Object> registeredClient(String clientId, Registration registered) {
    var client = new LinkedHashMap<String, Object>();
    client.put("client_id", clientId);
    if (registered == null)
      return client;
    if (registered.resource() != null)
      client.put("resource", registered.resource());
    if (registered.defaultResource() != null)
      client.put("default_resource", registered.defaultResource());
    return client;
  }

  private static TransitionModel<Registration, Registration> resourceTaken() {
    return onEvent(ResourceTaken).to(States.Rejected)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(409, "invalid_client_metadata", "Resource " + d.resource() + " is taken", Map.of(Taken, TakenResourceValue))).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  private static TransitionModel<Tuple2<RegistrationRequest, EntityId>, Registration> accepted() {
    return onEvent(RegistrationAccepted).to(States.Accepted)
        .assemble(c -> tuple(c.input(), c.timestamp().toEpochSecond()))
        .trigger(ClientRegistered).with(d -> d.t1().t1().registration()).on(Client).identifiedBy(d -> newEntityId(d.t1().t2()))
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(201, registered(d.t1().t1().t1().registration(), d.t1().t1().t1().secret(), d.t1().t2()))).on(Request).identifiedBy(entityIdFromSession())
        .output(d -> d.t1().t1().t1().t1().registration());
  }

  /// The registration of a client looked up, or null if there is none. isRejected() marks a rejected read as handled.
  private static Registration found(ProcessResult<Registration> client) {
    if (client.isRejected() || !client.isAccepted())
      return null;
    return client.accepted().event().getUnmarshalledData();
  }

  /// The client information response of RFC 7591 section 3.2.1, with the secret generated for the client, if any
  private static Map<String, Object> registered(Registration registration, String secret, long issuedAt) {
    var response = new LinkedHashMap<String, Object>();
    response.put("client_id", registration.clientId());
    if (registration.subject() != null)
      response.put("subject", registration.subject());
    response.put("client_id_issued_at", issuedAt);
    response.put("scope", Scopes.format(registration.scopes()));
    response.put("grant_types", registration.grantTypes());
    if (registration.grantTypes().contains(AuthorizationCode)) {
      response.put("response_types", List.of("code"));
      response.put("redirect_uris", registration.redirectUris());
    }
    response.put("token_endpoint_auth_method", registration.tokenEndpointAuthMethod());
    if (registration.jwks() != null)
      response.put("jwks", DataType.objectMapper.readTree(registration.jwks()));
    if (!registration.claims().isEmpty())
      response.put("claims", registration.claims());
    if (registration.dpopBoundAccessTokens())
      response.put("dpop_bound_access_tokens", true);
    if (registration.resource() != null)
      response.put("resource", registration.resource());
    if (!registration.tokenExchangeTargets().isEmpty())
      response.put("token_exchange_targets", registration.tokenExchangeTargets());
    if (registration.defaultResource() != null)
      response.put("default_resource", registration.defaultResource());
    if (secret != null) {
      response.put("client_secret", secret);
      // The secret does not expire, RFC 7591 section 3.2.1
      response.put("client_secret_expires_at", 0);
    }
    return response;
  }

}
