package com.github.thxmasj.backend.identityprovider;

import static com.github.thxmasj.backend.core.EntityType.Begin;
import static com.github.thxmasj.backend.core.EntitySelector.entityIdFromSession;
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
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.Set;
import java.util.regex.Pattern;

/// The clients of the identity provider. A client is registered by a client with the registration scope, and is
/// identified by its unique client id. A client may have a subject, which is the `sub` of its tokens instead of its
/// client id, for services which identify their callers by values a client id can't hold, e.g. URLs.
///
/// A client has the grant types it may use: the client credentials grant, to get tokens for itself, and the
/// authorization code grant, to sign users in with OpenID Connect at the redirect URIs it has registered.
///
/// A client authenticates to the token endpoint with the method it is registered with: with its secret by HTTP Basic,
/// `client_secret_basic`, or with a JWT signed with its private key, `private_key_jwt`, whose public keys it registers
/// instead of getting a secret. A client may have claims of its own, which go into the access tokens of its client
/// credentials grant, e.g. the organisation behind it.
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
  List<String> grantTypes = List.of(ClientCredentials, AuthorizationCode);

  /// The client authenticates with its secret by HTTP Basic, RFC 6749 section 2.3.1
  String ClientSecretBasic = "client_secret_basic";
  /// The client authenticates with a JWT signed with its private key, RFC 7523 section 2.2
  String PrivateKeyJwt = "private_key_jwt";
  List<String> tokenEndpointAuthMethods = List.of(ClientSecretBasic, PrivateKeyJwt);

  /// @param subject      the `sub` of the client's tokens, or null for its client id
  /// @param secretHash   the hash of the client's secret. The secret itself is never seen by the state machine.
  /// @param registeredBy the client id of the client which registered the client
  /// @param grantTypes   the grant types the client may use. Clients registered before there was a choice have the
  ///                     client credentials grant.
  /// @param redirectUris the URIs users may be redirected to with an authorization code, compared exactly
  /// @param tokenEndpointAuthMethod how the client authenticates, [#ClientSecretBasic] or [#PrivateKeyJwt]. Clients
  ///                                registered before there was a choice have a secret.
  /// @param jwks         the JWK set of the public keys of a client of [#PrivateKeyJwt], or null for a client with a
  ///                     secret, which has a secret hash instead
  /// @param claims       the claims of the client, which go into the access tokens of its client credentials grant
  /// @param dpopBoundAccessTokens whether the client always gets access tokens bound to its key by DPoP, RFC 9449
  ///                              section 5.2, so that its token requests without a DPoP proof are refused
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
      boolean dpopBoundAccessTokens
  ) {

    public Registration {
      grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of(ClientCredentials);
      redirectUris = redirectUris != null ? List.copyOf(redirectUris) : List.of();
      tokenEndpointAuthMethod = tokenEndpointAuthMethod != null ? tokenEndpointAuthMethod : ClientSecretBasic;
      // Kept in order, as they are given back in the registration response, which Map.copyOf would lose
      claims = Collections.unmodifiableMap(claims != null ? new LinkedHashMap<>(claims) : new LinkedHashMap<>());
    }

    /// The registration on behalf of the client
    public Registration registeredBy(String clientId) {
      return new Registration(clientId(), subject, secretHash, scopes, clientId, grantTypes, redirectUris, tokenEndpointAuthMethod, jwks, claims, dpopBoundAccessTokens);
    }

  }

  EventType<String, String> ClientIdClaimed = EventType.of(
      "Client id claimed",
      UUID.fromString("c4a1e8f2-93b7-4d06-8e5a-2f7b1c9d4e63"),
      DataType.string()
  );
  IdEntityType ClientIds = IdEntityType.of("ClientIds", UUID.fromString("5e8b2d7a-1f4c-4a93-b6e0-8c3d9f2a7b15"), ClientIdClaimed);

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
  EventType<Registration, Registration> RegistrationRejected = EventType.of(
      "Registration rejected",
      UUID.fromString("1a7e4c9d-2f63-4b05-8e9a-6d3c0b8f1e72"),
      DataType.json(Registration.class)
  );

  Pattern clientIdPattern = Pattern.compile("[A-Za-z0-9._~-]{1,100}");

  /// Client ids are restricted to characters which need no encoding anywhere, e.g. in a URL or a Basic credential
  static boolean isValidClientId(String clientId) {
    return clientId != null && clientIdPattern.matcher(clientId).matches();
  }

  int maxSubjectLength = 255;

  /// Subjects can be any text, e.g. a URL or a URN, but not blank, too long or with control characters
  static boolean isValidSubject(String subject) {
    return subject != null
        && !subject.isBlank()
        && subject.length() <= maxSubjectLength
        && subject.codePoints().noneMatch(Character::isISOControl);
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

  /// The grant types and redirect URIs of a registration: the authorization code grant requires redirect URIs, and
  /// redirect URIs are only for the authorization code grant
  ///
  /// @return why they are invalid, or null if they are valid
  static String invalidGrant(List<String> grantTypes, List<String> redirectUris) {
    if (grantTypes.isEmpty() || !Clients.grantTypes.containsAll(grantTypes))
      return "grant_types must be one or both of " + String.join(", ", Clients.grantTypes);
    if (redirectUris.stream().anyMatch(uri -> !isValidRedirectUri(uri)))
      return "redirect_uris must be absolute https URIs without fragments, or http URIs of the local host, of at most " + maxRedirectUriLength + " characters";
    if (grantTypes.contains(AuthorizationCode) && redirectUris.isEmpty())
      return "redirect_uris are required for the authorization_code grant";
    if (!grantTypes.contains(AuthorizationCode) && !redirectUris.isEmpty())
      return "redirect_uris are only for the authorization_code grant";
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
            onEvent(ClientRegistered).to(States.Registered).assembleInput().output(d -> d)
        ),
        States.Registered, List.of(
            onEvent(ClientLookedUp).toSelf().assemble((_, log) -> log.one(ClientRegistered)).output(d -> d)
        )
    );
  }

  private static Map<State, List<TransitionModel<?, ?>>> registrationTransitions() {
    return Map.of(
        Begin, List.of(
            // The client gets a new entity id, which its id entity is created with
            onEvent(RegistrationRequested).to(States.Accepted)
                .assemble(c -> tuple(c.input(), EntityId.newId()))
                .trigger(ClientIdClaimed).with(d -> d.t1().registration().clientId()).on(ClientIds).identifiedBy(d -> newEntityId(d.t2()))
                .when(d -> d.t2().isIdExists()).then(
                    onEvent(RegistrationRejected).to(States.Rejected)
                        .assembleInput()
                        .trigger(Replies.ReplyCreated).with(d -> Reply.error(409, "invalid_client_metadata", "Client id " + d.clientId() + " is taken")).on(Request).identifiedBy(entityIdFromSession())
                        .output(Tuple2::t1),
                    d -> d.t1().t1().registration()
                )
                .otherwise(
                    onEvent(RegistrationAccepted).to(States.Accepted)
                        .assemble(c -> tuple(c.input(), c.timestamp().toEpochSecond()))
                        .trigger(ClientRegistered).with(d -> d.t1().t1().registration()).on(Client).identifiedBy(d -> newEntityId(d.t1().t2()))
                        .trigger(Replies.ReplyCreated).with(d -> Reply.json(201, registered(d.t1().t1().t1().registration(), d.t1().t1().t1().secret(), d.t1().t2()))).on(Request).identifiedBy(entityIdFromSession())
                        .output(d -> d.t1().t1().t1().t1().registration()),
                    Tuple2::t1
                )
        ),
        States.Accepted, List.of(),
        States.Rejected, List.of()
    );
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
    if (secret != null) {
      response.put("client_secret", secret);
      // The secret does not expire, RFC 7591 section 3.2.1
      response.put("client_secret_expires_at", 0);
    }
    return response;
  }

}
