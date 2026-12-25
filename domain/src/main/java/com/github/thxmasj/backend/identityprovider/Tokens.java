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
import static com.github.thxmasj.backend.identityprovider.Clients.Client;
import static com.github.thxmasj.backend.identityprovider.Clients.ClientIdClaimed;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntitySelector;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.IdEntityType;
import com.github.thxmasj.backend.core.Severity;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.StateMachine.ProcessResult;
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.core.Tuples.Tuple3;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.identityprovider.Authorizations.Granted;
import com.github.thxmasj.backend.identityprovider.Authorizations.Redemption;
import com.github.thxmasj.backend.identityprovider.Clients.Registration;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;

/// Access tokens for the client credentials grant of RFC 6749 section 4.4, and access tokens and ID tokens for the
/// authorization code grant of section 4.1, with which users sign in to clients by OpenID Connect. Every token request
/// is an entity of its own, which records the tokens issued or why they were refused. Its entity id is the `jti` of
/// the access token. The claims of the user a token was issued for are read from its token request by the UserInfo
/// endpoint.
///
/// A public client, which has no credentials, names itself by its client id, and may only redeem codes, of
/// authorization requests with PKCE.
///
/// A token request with a DPoP proof, RFC 9449, gets an access token bound to the key of the proof, whichever grant and
/// client authentication it has. The proof is claimed, so that it is used once, before the tokens are issued.
///
/// A token request may name the client a token is for, its target, by a resource, RFC 8707: the token then has the
/// resource as its `aud`. A service a token was sent to, whose resource or client id is its `aud`, may exchange it for
/// a token for another service, by the token exchange grant of RFC 8693, on behalf of the subject of the token.
public interface Tokens {

  enum States implements State {
    Issued,
    UserTokensIssued,
    Exchanged,
    Refused
  }

  /// A JWT a client authenticates with, `private_key_jwt`, RFC 7523 section 2.2. The token endpoint has checked its
  /// claims, which don't depend on the client: that it is issued by the client for the identity provider, and expires
  /// soon. Its signature is verified here, with the keys of the client. It is only in the session of the request, as
  /// the input of its event, which is not stored.
  ///
  /// @param jwt the JWT, of which only the signature is still to be verified
  /// @param jti its `jti`, which can be used once
  record ClientAssertion(String jwt, String jti) {}

  /// The DPoP proof of RFC 9449 of a token request, which the token endpoint has verified, and with whose key the
  /// access token is bound. It is only in the session of the request, as the input of its event, which is not stored.
  ///
  /// @param jkt the JWK SHA-256 thumbprint of the key of the proof, the `cnf.jkt` of the access token
  /// @param jti its `jti`, which can be used once with the key
  record DPoPProof(String jkt, String jti) {}

  /// A token request of a client which is yet to be authenticated, with the hash of its secret or with a client
  /// assertion, of which one is null, or with neither as a public client
  ///
  /// @param scope    the requested scope, or null for all the scopes of the client
  /// @param proof    the DPoP proof of the request, or null for a bearer token
  /// @param resource the resource of the client the token is for, or null for none
  record Request(String clientId, String secretHash, ClientAssertion assertion, String scope, DPoPProof proof, String resource) {}

  /// @param subject   the `sub` of the token: the subject of the client, or its client id if it has none
  /// @param issuedAt  in seconds since the epoch
  /// @param expiresAt in seconds since the epoch
  /// @param claims    the claims of the client, see [Registration#claims()], none for a token of a user
  /// @param jkt       the thumbprint of the key the token is bound to by DPoP, its `cnf.jkt`, or null for a bearer token
  /// @param audience  the `aud` of the token, the resource or client id of the client it is for, or null for none, as
  ///                  a token for the identity provider itself has
  /// @param act       the actor of a token exchanged, its `act` of RFC 8693 section 4.1, or null
  record IssuedToken(String id, String clientId, String subject, String scope, long issuedAt, long expiresAt, Map<String, Object> claims, String jkt, String audience, Map<String, Object> act) {

    public IssuedToken {
      claims = claims != null ? Collections.unmodifiableMap(new LinkedHashMap<>(claims)) : Map.of();
      act = act != null ? Collections.unmodifiableMap(new LinkedHashMap<>(act)) : null;
    }

  }

  /// @param clientId    the client id the request claims, by its Basic credentials or the `iss` of its client
  ///                    assertion, which is not authenticated by a refusal of a failed client authentication or of a
  ///                    request refused before its client was authenticated, or null if it claims none
  /// @param error       an error code of RFC 6749 section 5.2
  /// @param description the description of the error response, which tells a failed client authentication by nothing
  ///                    but that it failed, so that it doesn't tell which client ids exist, nor how they authenticate
  /// @param reason      what was wrong, for the event log only, or null if the description tells it
  /// @param assertion   whether the client authenticated with a client assertion, rather than by the Authorization
  ///                    header or as a public client, which decides the status of a failed client authentication
  record Refusal(String clientId, String error, String description, String reason, boolean assertion) {}

  /// A token request with an authorization code of a client which is yet to be authenticated, with the hash of its
  /// secret or with a client assertion, of which one is null, or with neither as a public client
  ///
  /// @param codeHash      the hash of the code
  /// @param codeChallenge the S256 PKCE challenge of the code verifier, or null if the request had none
  /// @param proof         the DPoP proof of the request, or null for a bearer token
  /// @param resource      the resource of the client the access token is for, which must be that of the authorization
  ///                      request, or null for that of the authorization request
  record CodeRequest(String clientId, String secretHash, ClientAssertion assertion, String codeHash, String redirectUri, String codeChallenge, DPoPProof proof, String resource) {}

  /// The claims of an access token the identity provider issued, the subject token of a token exchange, which the
  /// token endpoint has verified: its signature, issuer and expiry. The token itself is only in the session of the
  /// request.
  ///
  /// @param id        its `jti`
  /// @param audience  its `aud`, none if it has none
  /// @param expiresAt in seconds since the epoch
  /// @param act       its `act`, if it was exchanged before, or null
  /// @param claims    its claims which the identity provider doesn't set, the claims of a client, see
  ///                  [Registration#claims()]
  /// @param jkt       the thumbprint of the key it is bound to by DPoP, its `cnf.jkt`, or null for a bearer token
  record SubjectToken(String id, String subject, String clientId, String scope, List<String> audience, long expiresAt, Map<String, Object> act, Map<String, Object> claims, String jkt) {

    public SubjectToken {
      scope = scope != null ? scope : "";
      audience = audience != null ? List.copyOf(audience) : List.of();
      act = act != null ? Collections.unmodifiableMap(new LinkedHashMap<>(act)) : null;
      claims = claims != null ? Collections.unmodifiableMap(new LinkedHashMap<>(claims)) : Map.of();
    }

  }

  /// A token exchange of RFC 8693 of a client which is yet to be authenticated, with the hash of its secret or with a
  /// client assertion, of which one is null, or with neither as a public client
  ///
  /// @param subjectToken        the subject token, or null if it is invalid
  /// @param invalidSubjectToken why the subject token is invalid, for the event log only, or null if it is valid
  /// @param target              the service the token is for, by a resource or the client id of a client, the
  ///                            `resource` or `audience` of the request
  /// @param scope               the requested scope, or null for all the scopes of the subject token
  /// @param proof               the DPoP proof of the request, or null for a bearer token
  record ExchangeRequest(
      String clientId,
      String secretHash,
      ClientAssertion assertion,
      SubjectToken subjectToken,
      String invalidSubjectToken,
      String target,
      String scope,
      DPoPProof proof
  ) {}

  /// The claims of an ID token, OpenID Connect Core section 2, and of the UserInfo response. The issuer is added when
  /// it is signed. The email and name are those of the user if the scopes `email` and `profile` were granted, and
  /// otherwise null.
  ///
  /// @param audience the client id of the client
  /// @param authTime when the user signed in, in seconds since the epoch
  record IdToken(
      String subject,
      String audience,
      String nonce,
      long authTime,
      long issuedAt,
      long expiresAt,
      String email,
      Boolean emailVerified,
      String name
  ) {}

  /// The tokens issued for a user signed in to a client
  record UserTokens(IssuedToken accessToken, IdToken idToken) {}

  EventType<Request, Void> TokenRequested = EventType.of(
      "Token requested",
      UUID.fromString("b6e1d4a9-2c75-4f08-9a3e-7d5b1c8f0e62"),
      DataType.json(Request.class),
      DataType.none()
  );
  EventType<IssuedToken, IssuedToken> TokenIssued = EventType.of(
      "Token issued",
      UUID.fromString("2d9a7e3c-5f18-4b64-a0d2-8e6c4b1f9a75"),
      DataType.json(IssuedToken.class)
  );
  EventType<Refusal, Refusal> TokenRefused = EventType.of(
      "Token refused",
      UUID.fromString("6a3f0c8e-1b47-4d92-b5e6-4c7d2a9e8f13"),
      DataType.json(Refusal.class)
  );
  /// A client assertion is used again, which its client doesn't do, so it may have been stolen. The client is answered
  /// as for any failed client authentication.
  EventType<Refusal, Refusal> ClientAssertionReused = EventType.of(
      "Client assertion reused",
      UUID.fromString("c6e2a9f4-1d73-4b58-8a0e-5f3b7d9c2e16"),
      DataType.json(Refusal.class)
  );

  EventType<CodeRequest, Void> CodeRedemptionRequested = EventType.of(
      "Code redemption requested",
      UUID.fromString("d93d1c03-54d1-419a-8165-c84f1c0197b9"),
      DataType.json(CodeRequest.class),
      DataType.none()
  );
  /// The client requesting a token is authenticated. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> TokenRequestAuthenticated = EventType.of(
      "Token request authenticated",
      UUID.fromString("5b0e7c3d-9a41-4f2e-8d6b-1c7a3e9f0b52"),
      DataType.unknown(),
      DataType.none()
  );
  /// The client requesting a token has signed its client assertion. Never stored, as it chooses the transition of the
  /// outcome, by whether the assertion was used before.
  EventType<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> TokenRequestAsserted = EventType.of(
      "Token request asserted",
      UUID.fromString("e8a4f2b6-3c97-4d10-a5e1-7b9d2c6f4a83"),
      DataType.unknown(),
      DataType.none()
  );
  /// The client redeeming a code has signed its client assertion. Never stored, as it chooses the transition of the
  /// outcome, by whether the assertion was used before.
  EventType<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> CodeRedemptionAsserted = EventType.of(
      "Code redemption asserted",
      UUID.fromString("2f6c9a1e-7d38-4b5f-9e02-4a8c1d7b3e65"),
      DataType.unknown(),
      DataType.none()
  );

  /// The client id and `jti` of a client assertion, which is claimed by the token request it authenticated, so that
  /// the assertion can be used once, also on another instance, RFC 7523 section 3. The claims are kept for good, as id events
  /// are, one for each token request authenticated by a client assertion, though an assertion which has expired could
  /// not be used again anyway.
  EventType<String, String> ClientAssertionClaimed = EventType.of(
      "Client assertion claimed",
      UUID.fromString("7c3b1e9d-4a62-4f85-b0d7-9e2a6c4f1b38"),
      DataType.string()
  );

  /// The client requesting a token has made a DPoP proof for it, whose key the token is bound to. Never stored, as it
  /// chooses the transition of the outcome, by whether the proof was used before.
  EventType<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> TokenRequestProven = EventType.of(
      "Token request proven",
      UUID.fromString("9e3d7b15-c842-4a6f-b0e9-5d1a8c3f7e26"),
      DataType.unknown(),
      DataType.none()
  );
  /// The client redeeming a code has made a DPoP proof for it, as for a token request. Never stored.
  EventType<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> CodeRedemptionProven = EventType.of(
      "Code redemption proven",
      UUID.fromString("4b8f2d6a-e173-4c95-a2d8-7f0c3e9b1a54"),
      DataType.unknown(),
      DataType.none()
  );
  /// A DPoP proof is used again, which its client doesn't do, so it may have been stolen. The client is answered as for
  /// any invalid proof.
  EventType<Refusal, Refusal> DPoPProofReused = EventType.of(
      "DPoP proof reused",
      UUID.fromString("d1f6a3c8-2b94-4e07-9c5a-8e3b7d0f2a61"),
      DataType.json(Refusal.class)
  );
  /// The key thumbprint and `jti` of a DPoP proof, which is claimed by the token request it was made for, so that the
  /// proof can be used once, also on another instance, RFC 9449 section 11.1. Kept for good, as id events are.
  EventType<String, String> DPoPProofClaimed = EventType.of(
      "DPoP proof claimed",
      UUID.fromString("6a2c9e4f-1d75-4b38-a0f6-3e8d5b7c9a12"),
      DataType.string()
  );
  /// The ids of the credentials a token request is made with which may be used once, its client assertion and its DPoP
  /// proof, which the token request claims as the events of the entity with its entity id
  IdEntityType CredentialIds = IdEntityType.of("CredentialIds", UUID.fromString("a1d7e3f9-6b24-4c8e-9f53-0e8b4d2a7c16"), ClientAssertionClaimed, DPoPProofClaimed);

  /// The client redeeming a code is authenticated. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> CodeRedemptionAuthenticated = EventType.of(
      "Code redemption authenticated",
      UUID.fromString("3cfde0fc-c751-4b60-9c75-8025e29175a1"),
      DataType.unknown(),
      DataType.none()
  );
  /// The code a client redeems was issued to it. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> CodeRedemptionMatched = EventType.of(
      "Code redemption matched",
      UUID.fromString("4011a156-9d33-4da6-ac55-28c0d85efde5"),
      DataType.unknown(),
      DataType.none()
  );
  EventType<UserTokens, UserTokens> UserTokensIssued = EventType.of(
      "User tokens issued",
      UUID.fromString("8702fa9a-a8d9-4d71-8c1d-d8cc0c6b86ae"),
      DataType.json(UserTokens.class)
  );
  /// The UserInfo endpoint is called with the access token of the token request
  EventType<Void, Void> UserInfoRequested = EventType.of(
      "User info requested",
      UUID.fromString("bf5cc0e6-d1cc-4bef-9fe9-ca3d07da929c")
  );

  /// The client requesting a token for a resource is authenticated, and the scope checked. Never stored, as it chooses
  /// the transition of the outcome, by whether the resource is that of a client.
  EventType<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> TokenForResourceRequested = EventType.of(
      "Token for resource requested",
      UUID.fromString("5c2e8a4f-7d13-4b96-a0e5-9f3b1c6d8a27"),
      DataType.unknown(),
      DataType.none()
  );

  EventType<ExchangeRequest, Void> TokenExchangeRequested = EventType.of(
      "Token exchange requested",
      UUID.fromString("1e7b4d9a-3c62-4f85-b0a8-6d2f9c4e7b31"),
      DataType.json(ExchangeRequest.class),
      DataType.none()
  );
  /// The client exchanging a token is authenticated. Never stored, as it chooses the transition of the outcome.
  EventType<Tuple2<Tuple3<ExchangeRequest, UUID, ZonedDateTime>, Registration>, Void> TokenExchangeAuthenticated = EventType.of(
      "Token exchange authenticated",
      UUID.fromString("8a3f6c1e-2d94-4b07-9e5a-4c7b1f8d3e62"),
      DataType.unknown(),
      DataType.none()
  );
  /// The client exchanging a token has signed its client assertion, as for a token request. Never stored.
  EventType<Tuple2<Tuple3<ExchangeRequest, UUID, ZonedDateTime>, Registration>, Void> TokenExchangeAsserted = EventType.of(
      "Token exchange asserted",
      UUID.fromString("d4b9e2a7-6f31-4c58-8b0d-2e7a5c9f1b46"),
      DataType.unknown(),
      DataType.none()
  );
  /// The client exchanging a token has made a DPoP proof for it, as for a token request. Never stored.
  EventType<Tuple2<Tuple3<ExchangeRequest, UUID, ZonedDateTime>, Registration>, Void> TokenExchangeProven = EventType.of(
      "Token exchange proven",
      UUID.fromString("2c6a9f4d-8e17-4b53-a6c0-5d1e8b3f7a94"),
      DataType.unknown(),
      DataType.none()
  );
  /// The token issued for the target of a token exchange, on behalf of the subject of the subject token
  EventType<IssuedToken, IssuedToken> TokenExchanged = EventType.of(
      "Token exchanged",
      UUID.fromString("f7d2b5e8-4a19-4c63-9b0e-1a6c3f8d5e27"),
      DataType.json(IssuedToken.class)
  );

  /// The token requests, whose tokens live as long as the lifetime
  static EntityType tokenRequest(Duration lifetime) {
    return EntityType.of("Token request", UUID.fromString("4f8c2a6e-9d13-4b70-8e5f-3a1d7c9b2e48"), () -> transitions(lifetime));
  }

  private static Map<State, List<TransitionModel<?, ?>>> transitions(Duration lifetime) {
    return Map.of(
        Begin, List.of(
            // A request of an authenticated client refused at the endpoint, e.g. with a secret in its form too
            refuse(),
            onEvent(TokenRequested).to(States.Issued)
                .assemble(c -> tuple(c.input(), c.log().entityId(), c.timestamp()))
                .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.t1().clientId()))
                // Why the client isn't authenticated, if it isn't, found once, as it verifies the signature of a client
                // assertion. isRejected() in authenticationFailure marks a rejected read as handled.
                .map(d -> tuple(d.t1(), d.t2(), authenticationFailure(d.t2(), d.t1().t1().secretHash(), d.t1().t1().assertion())))
                // An unknown client, a wrong secret and a client assertion which isn't the client's are refused alike,
                // so the response does not tell which client ids exist
                .when(d -> d.t3() != null).then(refuse(), d -> invalidClient(d.t1().t1().clientId(), d.t1().t1().assertion(), d.t3()))
                // Before the assertion is claimed, as for a code redemption
                .when(d -> !registration(d.t2()).grantTypes().contains(Clients.ClientCredentials)).then(
                    refuse(),
                    d -> new Refusal(d.t1().t1().clientId(), "unauthorized_client", "The client may not use the client_credentials grant", null, d.t1().t1().assertion() != null)
                )
                .when(d -> registration(d.t2()).dpopBoundAccessTokens() && d.t1().t1().proof() == null).then(
                    refuse(),
                    d -> proofRequired(d.t1().t1().clientId(), d.t1().t1().assertion())
                )
                // The credentials are claimed before the request is checked any further, the assertion first
                .when(d -> d.t1().t1().assertion() != null).then(
                    claimAssertion(TokenRequestAsserted, States.Issued, d -> d.t1().t1().clientId(), d -> d.t1().t1().assertion(), d -> d.t1().t1().proof(), tokenRequestProven(lifetime), clientCredentials(lifetime)),
                    d -> tuple(d.t1(), registration(d.t2()))
                )
                .when(d -> d.t1().t1().proof() != null).then(tokenRequestProven(lifetime), d -> tuple(d.t1(), registration(d.t2())))
                .otherwise(clientCredentials(lifetime), d -> tuple(d.t1(), registration(d.t2()))),
            onEvent(CodeRedemptionRequested).to(States.UserTokensIssued)
                .assemble(c -> tuple(c.input(), c.log().entityId(), c.timestamp()))
                .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.t1().clientId()))
                // As for a token request
                .map(d -> tuple(d.t1(), d.t2(), authenticationFailure(d.t2(), d.t1().t1().secretHash(), d.t1().t1().assertion())))
                .when(d -> d.t3() != null).then(refuse(), d -> invalidClient(d.t1().t1().clientId(), d.t1().t1().assertion(), d.t3()))
                .when(d -> !registration(d.t2()).grantTypes().contains(Clients.AuthorizationCode)).then(
                    refuse(),
                    d -> new Refusal(d.t1().t1().clientId(), "unauthorized_client", "The client may not use the authorization_code grant", null, d.t1().t1().assertion() != null)
                )
                .when(d -> registration(d.t2()).dpopBoundAccessTokens() && d.t1().t1().proof() == null).then(
                    refuse(),
                    d -> proofRequired(d.t1().t1().clientId(), d.t1().t1().assertion())
                )
                // The client is authenticated, and its credentials are claimed, the assertion first, before the code
                // is redeemed, so that a credential used again doesn't use up the code. redeem then checks that the
                // code is the client's before using it up.
                .when(d -> d.t1().t1().assertion() != null).then(
                    claimAssertion(CodeRedemptionAsserted, States.UserTokensIssued, d -> d.t1().clientId(), d -> d.t1().assertion(), d -> d.t1().proof(), codeRedemptionProven(lifetime), redeem(lifetime)),
                    Tuple3::t1
                )
                .when(d -> d.t1().t1().proof() != null).then(codeRedemptionProven(lifetime), Tuple3::t1)
                .otherwise(redeem(lifetime), Tuple3::t1),
            onEvent(TokenExchangeRequested).to(States.Exchanged)
                .assemble(c -> tuple(c.input(), c.log().entityId(), c.timestamp()))
                .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.t1().clientId()))
                // As for a token request
                .map(d -> tuple(d.t1(), d.t2(), authenticationFailure(d.t2(), d.t1().t1().secretHash(), d.t1().t1().assertion())))
                .when(d -> d.t3() != null).then(refuse(), d -> invalidClient(d.t1().t1().clientId(), d.t1().t1().assertion(), d.t3()))
                .when(d -> !registration(d.t2()).grantTypes().contains(Clients.TokenExchange)).then(
                    refuse(),
                    d -> new Refusal(d.t1().t1().clientId(), "unauthorized_client", "The client may not use the token exchange grant", null, d.t1().t1().assertion() != null)
                )
                .when(d -> registration(d.t2()).dpopBoundAccessTokens() && d.t1().t1().proof() == null).then(
                    refuse(),
                    d -> proofRequired(d.t1().t1().clientId(), d.t1().t1().assertion())
                )
                .when(d -> d.t1().t1().assertion() != null).then(
                    claimAssertion(TokenExchangeAsserted, States.Exchanged, d -> d.t1().t1().clientId(), d -> d.t1().t1().assertion(), d -> d.t1().t1().proof(), tokenExchangeProven(lifetime), exchange(lifetime)),
                    d -> tuple(d.t1(), registration(d.t2()))
                )
                .when(d -> d.t1().t1().proof() != null).then(tokenExchangeProven(lifetime), d -> tuple(d.t1(), registration(d.t2())))
                .otherwise(exchange(lifetime), d -> tuple(d.t1(), registration(d.t2())))
        ),
        // The token of a client is not one of a user, which the UserInfo endpoint refuses
        States.Issued, List.of(notOfAUser(TokenIssued)),
        // Nor is a token exchanged, which has no ID token, even if its subject is a user
        States.Exchanged, List.of(notOfAUser(TokenExchanged)),
        States.UserTokensIssued, List.of(
            onEvent(UserInfoRequested).toSelf()
                .assemble((_, log) -> log.one(UserTokensIssued))
                .trigger(Replies.ReplyCreated).with(d -> Reply.json(200, userInfo(d.idToken()))).on(Request).identifiedBy(entityIdFromSession())
                .output()
        ),
        States.Refused, List.of()
    );
  }

  /// The UserInfo request with an access token which is not one of a user, of the token issued by the event type
  private static TransitionModel<Void, Void> notOfAUser(EventType<IssuedToken, IssuedToken> issued) {
    return onEvent(UserInfoRequested).toSelf()
        .assemble((_, log) -> log.one(issued))
        // Refused with the scheme of the token, as a token bound to a key is only accepted with DPoP
        .trigger(Replies.ReplyCreated).with(d -> Reply.tokenError(401, "invalid_token", "The access token is not one of a user", d.jkt() != null ? "DPoP" : "Bearer")).on(Request).identifiedBy(entityIdFromSession())
        .output();
  }

  /// Issues the token of an authenticated client of the client credentials grant
  private static TransitionModel<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> clientCredentials(Duration lifetime) {
    return onEvent(TokenRequestAuthenticated).to(States.Issued)
        .assembleInput()
        .when(d -> d.t1().t1().scope() != null && !d.t2().scopes().containsAll(Scopes.parse(d.t1().t1().scope()))).then(
            refuse(),
            d -> new Refusal(d.t1().t1().clientId(), "invalid_scope", "The requested scope exceeds the scope of the client", null, d.t1().t1().assertion() != null)
        )
        .when(d -> resource(d.t1().t1(), d.t2()) != null).then(tokenForResource(lifetime), d -> d)
        .otherwise(tokenIssued(TokenIssued, States.Issued), d -> issue(d.t1(), d.t2(), null, lifetime));
  }

  /// The resource a token request is for: the one it names, or else the default resource of the client, unless it asks
  /// for the registration scope alone, which is for the identity provider itself, so that a client with a default
  /// resource can still get a token for registering clients, also without scope if it has no other. With other scopes, the token is for the default resource,
  /// and is refused for the registration scope, so that the other scopes don't come in a token without an audience.
  private static String resource(Request request, Registration client) {
    if (request.resource() != null)
      return request.resource();
    if (request.scope() != null && Scopes.parse(request.scope()).stream().distinct().toList().equals(List.of(Clients.RegistrationScope)))
      return null;
    // Without scope, a client of the registration scope alone, a registrar, asks for it too
    if (request.scope() == null && client.scopes().stream().distinct().toList().equals(List.of(Clients.RegistrationScope)))
      return null;
    return client.defaultResource();
  }

  /// Issues the token of the client credentials grant for a resource, the one it names or else the default resource of
  /// the client, which must be that of a client
  private static TransitionModel<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> tokenForResource(Duration lifetime) {
    return onEvent(TokenForResourceRequested).to(States.Issued)
        .assembleInput()
        .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(Clients.ResourceClaimed, resource(d.t1().t1(), d.t2())))
        .when(d -> found(d.t2()) == null && d.t1().t1().t1().resource() == null).then(
            refuse(),
            d -> new Refusal(d.t1().t1().t1().clientId(), "invalid_target", "The default resource of the client is unknown", null, d.t1().t1().t1().assertion() != null)
        )
        .when(d -> found(d.t2()) == null).then(
            refuse(),
            d -> unknownResource(d.t1().t1().t1().clientId(), d.t1().t1().t1().assertion())
        )
        // A token for registering clients is for the identity provider alone, and never for a resource, which could
        // register clients with it
        .when(d -> d.t1().t1().t1().scope() != null && Scopes.parse(d.t1().t1().t1().scope()).contains(Clients.RegistrationScope)).then(
            refuse(),
            d -> new Refusal(d.t1().t1().t1().clientId(), "invalid_scope", "The scope " + Clients.RegistrationScope + " is not for a resource", null, d.t1().t1().t1().assertion() != null)
        )
        .otherwise(tokenIssued(TokenIssued, States.Issued), d -> issue(d.t1().t1(), d.t1().t2(), resource(d.t1().t1().t1(), d.t1().t2()), lifetime));
  }

  /// The refusal of a request for a resource which is not that of a client, RFC 8707 section 2
  private static Refusal unknownResource(String clientId, ClientAssertion assertion) {
    return new Refusal(clientId, "invalid_target", "The resource is unknown", null, assertion != null);
  }

  /// Claims the DPoP proof of a token exchange, before the subject token is checked
  private static TransitionModel<Tuple2<Tuple3<ExchangeRequest, UUID, ZonedDateTime>, Registration>, Void> tokenExchangeProven(Duration lifetime) {
    return claimProof(TokenExchangeProven, States.Exchanged, d -> d.t1().t1().clientId(), d -> d.t1().t1().proof(), d -> d.t1().t1().assertion() != null, exchange(lifetime));
  }

  /// Exchanges the subject token of an authenticated client for a token for the target, RFC 8693 section 2. The subject
  /// token must have been issued for the client, by its resource or client id in its `aud`, so that a service only
  /// exchanges the tokens sent to it, and the target must be one of the targets of the client: a resource, which needn't
  /// be that of a client, so that a service behind the client, e.g. the API behind an MCP server, needn't be registered,
  /// or a client, by its client id or resource. A subject token which is invalid or not issued for the client is
  /// `invalid_request`, section 2.2.2.
  private static TransitionModel<Tuple2<Tuple3<ExchangeRequest, UUID, ZonedDateTime>, Registration>, Void> exchange(Duration lifetime) {
    return onEvent(TokenExchangeAuthenticated).to(States.Exchanged)
        .assembleInput()
        .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> target(d.t1().t1().target()))
        // found() marks a rejected read of an unknown target as handled
        .map(d -> tuple(d.t1().t1(), d.t1().t2(), found(d.t2())))
        .when(d -> d.t1().t1().subjectToken() == null).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_request", "The subject token is invalid", d.t1().t1().invalidSubjectToken())
        )
        .when(d -> d.t1().t1().subjectToken().audience().stream().noneMatch(d.t2()::isNamedBy)).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_request", "The subject token was not issued for the client", null)
        )
        .when(d -> d.t1().t1().subjectToken().expiresAt() <= d.t1().t3().toEpochSecond()).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_request", "The subject token is invalid", "The subject token has expired")
        )
        // A token bound by DPoP is exchanged for one bound by DPoP, to the key of the client exchanging it, so that
        // the token on its behalf can't be used by anyone who gets hold of it either
        .when(d -> d.t1().t1().subjectToken().jkt() != null && d.t1().t1().proof() == null).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_dpop_proof", "The subject token is bound by DPoP, so the client must send a DPoP proof", null)
        )
        .when(d -> d.t1().t1().scope() != null && !Scopes.parse(d.t1().t1().subjectToken().scope()).containsAll(Scopes.parse(d.t1().t1().scope()))).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_scope", "The requested scope exceeds the scope of the subject token", null)
        )
        // A token for registering clients is the registrar's own, and is never passed on to another client
        .when(d -> d.t1().t1().scope() != null && Scopes.parse(d.t1().t1().scope()).contains(Clients.RegistrationScope)).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_scope", "The scope " + Clients.RegistrationScope + " can't be exchanged", null)
        )
        // Nor is a token of that scope alone exchanged for one of no scope
        .when(d -> d.t1().t1().scope() == null && Scopes.parse(d.t1().t1().subjectToken().scope()).equals(List.of(Clients.RegistrationScope))).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_scope", "The scope " + Clients.RegistrationScope + " can't be exchanged", null)
        )
        // A chain of exchanges is limited, as each nests the actors before it in the token
        .when(d -> actors(d.t1().t1().subjectToken().act()) >= maxActors).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_request", "The subject token was exchanged too many times", "The subject token has " + maxActors + " actors")
        )
        .when(d -> !isTargetOf(d.t2(), d.t1().t1().target(), d.t3())).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_target", "The client may not exchange tokens for the target", null)
        )
        // A target named by a client id is a client, which is the only way to tell its audience
        .when(d -> d.t3() == null && Clients.isValidClientId(d.t1().t1().target())).then(
            refuse(),
            d -> exchangeRefusal(d.t1().t1(), "invalid_target", "The target is unknown", null)
        )
        .otherwise(tokenIssued(TokenExchanged, States.Exchanged), d -> exchanged(d.t1(), d.t2(), d.t3() != null ? d.t3().audience() : d.t1().t1().target(), lifetime));
  }

  /// Whether the target is one of the targets of the client: as it is named, or, if it is a client, by its client id or
  /// resource, so that a client of the target may be named either way
  ///
  /// @param client the client of the target, or null if it is no client's
  private static boolean isTargetOf(Registration exchanger, String target, Registration client) {
    return exchanger.tokenExchangeTargets().contains(target)
        || client != null && exchanger.tokenExchangeTargets().stream().anyMatch(client::isNamedBy);
  }

  /// The most actors a token exchanged has, the client exchanging it and those of the exchanges before it, so that a
  /// chain of exchanges, e.g. of two services exchanging a token back and forth, doesn't grow the token without bound
  int maxActors = 5;

  /// The number of actors of an `act`, which has the actor before it nested as its own `act`
  private static int actors(Map<String, Object> act) {
    int actors = 0;
    for (Object current = act; current instanceof Map<?, ?> map; current = map.get("act"))
      actors++;
    return actors;
  }

  private static Refusal exchangeRefusal(ExchangeRequest request, String error, String description, String reason) {
    return new Refusal(request.clientId(), error, description, reason, request.assertion() != null);
  }

  /// The token for the target of a token exchange, with its audience: of the subject and with the claims of the subject token, for the
  /// client which exchanged it, with the scope requested or all those of the subject token but the registration scope,
  /// which is never exchanged, and expiring with the
  /// subject token at the latest. Its actor is the client, with the actor of the subject token, if any, as its actor,
  /// RFC 8693 section 4.1.
  ///
  /// @param audience the resource of the target, or its client id if it is a client without one
  private static IssuedToken exchanged(Tuple3<ExchangeRequest, UUID, ZonedDateTime> request, Registration client, String audience, Duration lifetime) {
    SubjectToken subjectToken = request.t1().subjectToken();
    String scope = request.t1().scope() != null ?
        Scopes.format(Scopes.parse(request.t1().scope())) :
        Scopes.format(Scopes.parse(subjectToken.scope()).stream().filter(s -> !s.equals(Clients.RegistrationScope)).toList());
    long issuedAt = request.t3().toEpochSecond();
    var act = new LinkedHashMap<String, Object>();
    act.put("sub", client.tokenSubject());
    if (subjectToken.act() != null)
      act.put("act", subjectToken.act());
    return new IssuedToken(
        request.t2().toString(),
        client.clientId(),
        subjectToken.subject(),
        scope,
        issuedAt,
        Math.min(issuedAt + lifetime.toSeconds(), subjectToken.expiresAt()),
        subjectToken.claims(),
        jkt(request.t1().proof()),
        audience,
        act
    );
  }

  /// How the client a target names is found: by its client id, or by its resource, which is never a client id
  private static EntitySelector target(String target) {
    return Clients.isValidClientId(target) ? idEvent(ClientIdClaimed, target) : idEvent(Clients.ResourceClaimed, target);
  }

  /// The registration of a client looked up, or null if there is none. isRejected() marks a rejected read as handled.
  private static Registration found(ProcessResult<Registration> client) {
    if (client.isRejected() || !client.isAccepted())
      return null;
    return client.accepted().event().getUnmarshalledData();
  }

  /// Claims the DPoP proof of a token request, before its scope is checked
  private static TransitionModel<Tuple2<Tuple3<Request, UUID, ZonedDateTime>, Registration>, Void> tokenRequestProven(Duration lifetime) {
    return claimProof(TokenRequestProven, States.Issued, d -> d.t1().t1().clientId(), d -> d.t1().t1().proof(), d -> d.t1().t1().assertion() != null, clientCredentials(lifetime));
  }

  /// Claims the DPoP proof of a code redemption, before the code is redeemed, so that a proof used again doesn't use up
  /// the code
  private static TransitionModel<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> codeRedemptionProven(Duration lifetime) {
    return claimProof(CodeRedemptionProven, States.UserTokensIssued, d -> d.t1().clientId(), d -> d.t1().proof(), d -> d.t1().assertion() != null, redeem(lifetime));
  }

  private static TransitionModel<IssuedToken, IssuedToken> tokenIssued(EventType<IssuedToken, IssuedToken> eventType, State state) {
    return onEvent(eventType).to(state)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(200, d)).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// Claims the DPoP proof the access token is bound with, and goes on with the request if the proof wasn't used
  /// before. A proof used before is a [#DPoPProofReused], answered as any other invalid proof.
  ///
  /// @param eventType the event of the request whose client made the proof, which is never stored
  /// @param next      the transition going on with the request
  private static <R> TransitionModel<R, Void> claimProof(
      EventType<R, Void> eventType,
      State state,
      Function<R, String> clientId,
      Function<R, DPoPProof> proof,
      Function<R, Boolean> asserted,
      TransitionModel<R, ?> next
  ) {
    // An id of the token request, as its client assertion is, which it may have claimed before
    return onEvent(eventType).to(state)
        .assemble(c -> tuple(c.input(), c.entityId()))
        .trigger(DPoPProofClaimed).with(d -> proof.apply(d.t1()).jkt() + " " + proof.apply(d.t1()).jti()).on(CredentialIds).identifiedBy(d -> entityId(d.t2(), CreateIfNotExists))
        .when(d -> d.t2().isIdExists()).then(
            refuse(DPoPProofReused),
            d -> invalidProof(clientId.apply(d.t1().t1()), asserted.apply(d.t1().t1()), "The DPoP proof was used before")
        )
        .otherwise(next, d -> d.t1().t1());
  }

  /// A token request with an invalid DPoP proof, which the client is told nothing about but that the proof is invalid.
  /// What is wrong with it is told the event log.
  ///
  /// @param asserted whether the client authenticated with a client assertion
  /// @param reason   what is wrong with the proof
  static Refusal invalidProof(String clientId, boolean asserted, String reason) {
    return new Refusal(clientId, "invalid_dpop_proof", "The DPoP proof is invalid", reason, asserted);
  }

  /// The refusal of a token request without a DPoP proof of a client registered with `dpop_bound_access_tokens`
  private static Refusal proofRequired(String clientId, ClientAssertion assertion) {
    return new Refusal(clientId, "invalid_dpop_proof", "The client must send a DPoP proof", "The client is registered with dpop_bound_access_tokens", assertion != null);
  }

  /// Claims the client assertion a client authenticated with, and goes on with the authenticated request if it wasn't
  /// used before. An assertion used before is a [#ClientAssertionReused], answered as any other failed client
  /// authentication.
  ///
  /// @param eventType     the event of the request whose client signed its assertion, which is never stored
  /// @param proof         the DPoP proof of the request, or null if it has none
  /// @param proven        the transition claiming the DPoP proof of the request, if it has one
  /// @param authenticated the transition of the authenticated request
  private static <R> TransitionModel<R, Void> claimAssertion(
      EventType<R, Void> eventType,
      State state,
      Function<R, String> clientId,
      Function<R, ClientAssertion> assertion,
      Function<R, DPoPProof> proof,
      TransitionModel<R, ?> proven,
      TransitionModel<R, ?> authenticated
  ) {
    return onEvent(eventType).to(state)
        .assemble(c -> tuple(c.input(), c.entityId()))
        .trigger(ClientAssertionClaimed).with(d -> clientId.apply(d.t1()) + " " + assertion.apply(d.t1()).jti()).on(CredentialIds).identifiedBy(d -> newEntityId(d.t2()))
        .when(d -> d.t2().isIdExists()).then(
            refuse(ClientAssertionReused),
            d -> invalidClient(clientId.apply(d.t1().t1()), assertion.apply(d.t1().t1()), "The client assertion was used before")
        )
        .when(d -> proof.apply(d.t1().t1()) != null).then(proven, d -> d.t1().t1())
        .otherwise(authenticated, d -> d.t1().t1());
  }

  /// Why the client isn't authenticated by the credentials of its method, the secret of its secret hash or the client
  /// assertion signed with one of its keys, or none for a public client, or null if it is
  ///
  /// @param client the client looked up, which is rejected if it is unknown
  /// @param secretHash the hash of the secret of the request, or null if it has none
  /// @param assertion  the client assertion of the request, or null if it has none. A request with neither is one of a
  ///                   public client, which names itself by `client_id` only.
  private static String authenticationFailure(ProcessResult<Registration> client, String secretHash, ClientAssertion assertion) {
    // isRejected() marks a rejected read as handled
    if (client.isRejected() || !client.isAccepted())
      return "The client is unknown";
    Registration registration = registration(client);
    if (registration.isPublic())
      return secretHash != null || assertion != null ? "The client is a public client, which has no credentials" : null;
    if (secretHash == null && assertion == null)
      return "The client authenticates with " + registration.tokenEndpointAuthMethod() + ", not as a public client";
    if (registration.tokenEndpointAuthMethod().equals(Clients.PrivateKeyJwt)) {
      if (assertion == null)
        return "The client authenticates with private_key_jwt, not with a secret";
      if (!ClientKeys.verifies(assertion.jwt(), registration.jwks()))
        return "The client assertion is not signed by a key of the client";
      return null;
    }
    if (assertion != null)
      return "The client authenticates with a secret, not with a client assertion";
    if (registration.secretHash() == null || !Secrets.matches(secretHash, registration.secretHash()))
      return "The secret is wrong";
    return null;
  }

  /// A failed client authentication, which the client is told nothing about but that it failed, so that it does not
  /// tell which client ids exist, nor how they authenticate. What failed is told the event log.
  ///
  /// @param assertion the client assertion the client authenticated with, or null if it used the Authorization header
  /// @param reason    what failed
  private static Refusal invalidClient(String clientId, ClientAssertion assertion, String reason) {
    return new Refusal(clientId, "invalid_client", "Client authentication failed", reason, assertion != null);
  }

  /// Looks up the code of an authenticated client, and redeems it if it was issued to the client. A code issued to
  /// another client is refused without being used up, as a public client has no credentials which would keep anyone
  /// who names it from using up the codes of others. Every refusal is the `invalid_grant` of RFC 6749 section 5.2.
  private static TransitionModel<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> redeem(Duration lifetime) {
    return onEvent(CodeRedemptionAuthenticated).to(States.UserTokensIssued)
        .assembleInput()
        .trigger(Authorizations.CodeLookedUp).on(Authorizations.Authorization).identifiedBy(d -> idEvent(Authorizations.CodeClaimed, d.t1().codeHash()))
        // isRejected() marks a rejected lookup, of a code which is unknown or used, as handled
        .when(d -> d.t2().isRejected() || !d.t2().isAccepted()).then(
            refuse(),
            d -> invalidGrant(d.t1().t1(), "The authorization code is invalid or used")
        )
        // Told as a code which is invalid or used, so that no one can tell a live code from a dead one by naming a
        // public client, which a code of another client wouldn't use up
        .when(d -> !d.t2().accepted().event().getUnmarshalledData().clientId().equals(d.t1().t1().clientId())).then(
            refuse(),
            d -> new Refusal(d.t1().t1().clientId(), "invalid_grant", "The authorization code is invalid or used", "The authorization code was issued to another client", d.t1().t1().assertion() != null)
        )
        .otherwise(redeemMatched(lifetime), Tuple2::t1);
  }

  /// Redeems the code issued to the client. The code is used up by the attempt, so a code which is refused, e.g. for a
  /// wrong code verifier, can't be tried again.
  private static TransitionModel<Tuple3<CodeRequest, UUID, ZonedDateTime>, Void> redeemMatched(Duration lifetime) {
    return onEvent(CodeRedemptionMatched).to(States.UserTokensIssued)
        .assembleInput()
        .trigger(Authorizations.CodeRedeemed).with(d -> new Redemption(d.t2().toString(), d.t1().clientId())).on(Authorizations.Authorization).identifiedBy(d -> idEvent(Authorizations.CodeClaimed, d.t1().codeHash()))
        .when(d -> d.t2().isRejected() || !d.t2().isAccepted()).then(
            refuse(),
            d -> invalidGrant(d.t1().t1(), "The authorization code is invalid or used")
        )
        .when(d -> !granted(d.t2()).request().redirectUri().equals(d.t1().t1().redirectUri())).then(
            refuse(),
            d -> invalidGrant(d.t1().t1(), "The redirect URI differs from that of the authorization request")
        )
        .when(d -> !Objects.equals(granted(d.t2()).request().codeChallenge(), d.t1().t1().codeChallenge())).then(
            refuse(),
            d -> invalidGrant(d.t1().t1(), d.t1().t1().codeChallenge() == null ? "The code verifier is missing" : "The code verifier does not match the code challenge")
        )
        .when(d -> d.t1().t3().toEpochSecond() > granted(d.t2()).authentication().issuedAt() + Authorizations.CodeLifetime.toSeconds()).then(
            refuse(),
            d -> invalidGrant(d.t1().t1(), "The authorization code has expired")
        )
        // The resource of a token request is one of those of the authorization request, RFC 8707 section 2.2, which has
        // one at most. The code is used up, as by any other refusal.
        .when(d -> d.t1().t1().resource() != null && !d.t1().t1().resource().equals(granted(d.t2()).request().resource())).then(
            refuse(),
            d -> new Refusal(d.t1().t1().clientId(), "invalid_target", "The resource is not that of the authorization request", null, d.t1().t1().assertion() != null)
        )
        .otherwise(userTokensIssued(), d -> userTokens(d.t1(), granted(d.t2()), lifetime));
  }

  private static TransitionModel<UserTokens, UserTokens> userTokensIssued() {
    return onEvent(UserTokensIssued).to(States.UserTokensIssued)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(200, d)).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  private static Refusal invalidGrant(CodeRequest request, String description) {
    return new Refusal(request.clientId(), "invalid_grant", description, null, request.assertion() != null);
  }

  private static Granted granted(ProcessResult<Granted> result) {
    return result.accepted().event().getUnmarshalledData();
  }

  /// The access token, for the UserInfo endpoint, and the ID token of the user signed in to the client
  private static UserTokens userTokens(Tuple3<CodeRequest, UUID, ZonedDateTime> request, Granted granted, Duration lifetime) {
    long issuedAt = request.t3().toEpochSecond();
    long expiresAt = issuedAt + lifetime.toSeconds();
    var user = granted.authentication().user();
    var scopes = Scopes.parse(granted.request().scope());
    boolean email = scopes.contains("email");
    boolean profile = scopes.contains("profile");
    return new UserTokens(
        new IssuedToken(request.t2().toString(), request.t1().clientId(), user.subject(), granted.request().scope(), issuedAt, expiresAt, null, jkt(request.t1().proof()), granted.request().resource(), null),
        new IdToken(
            user.subject(),
            request.t1().clientId(),
            granted.request().nonce(),
            granted.authentication().authTime(),
            issuedAt,
            expiresAt,
            email ? user.email() : null,
            email && user.email() != null ? Boolean.TRUE.equals(user.emailVerified()) : null,
            profile ? user.name() : null
        )
    );
  }

  /// The UserInfo response of OpenID Connect Core section 5.3.2: the claims of the user in the ID token
  private static Map<String, Object> userInfo(IdToken idToken) {
    var claims = new LinkedHashMap<String, Object>();
    claims.put("sub", idToken.subject());
    if (idToken.email() != null) {
      claims.put("email", idToken.email());
      claims.put("email_verified", idToken.emailVerified());
    }
    if (idToken.name() != null)
      claims.put("name", idToken.name());
    return claims;
  }

  /// A refused token request is a warning for monitoring, as many of them may be an attempt to guess a secret
  private static TransitionModel<Refusal, Refusal> refuse() {
    return refuse(TokenRefused);
  }

  /// A refused token request, of the event type naming why
  private static TransitionModel<Refusal, Refusal> refuse(EventType<Refusal, Refusal> eventType) {
    return onEvent(eventType).to(States.Refused).severity(Severity.Warning)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(Tokens::reply).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// The error response of RFC 6749 section 5.2, without the reason, which is for the event log only. A failed client
  /// authentication by the Authorization header is answered with 401, to which the response creator of the token
  /// endpoint of the API adds the WWW-Authenticate header with its realm.
  private static Reply reply(Refusal refusal) {
    return Reply.error(status(refusal), refusal.error(), refusal.description());
  }

  /// The status code of the error response of a refusal: 401 for a failed client authentication by the Authorization
  /// header, or of a request without credentials, such as a public client's, with the challenge of HTTP Basic, which
  /// RFC 6749 section 5.2 allows to tell which scheme a client authenticates with, and 400 otherwise, also for one by a
  /// client assertion, as a 401 must have a challenge, RFC 9110 section 15.5.2, and there is none of client assertions
  static int status(Refusal refusal) {
    return refusal.error().equals("invalid_client") && !refusal.assertion() ? 401 : 400;
  }

  private static Registration registration(ProcessResult<Registration> result) {
    return result.accepted().event().getUnmarshalledData();
  }

  /// The token is issued with the requested scope, or with all the scopes of the client if none were requested, but
  /// the registration scope for a resource, and with the claims of the client
  ///
  /// @param audience the resource the token is for, or null for none
  private static IssuedToken issue(Tuple3<Request, UUID, ZonedDateTime> request, Registration client, String audience, Duration lifetime) {
    String scope = request.t1().scope() != null ?
        Scopes.format(Scopes.parse(request.t1().scope())) :
        Scopes.format(client.scopes().stream().filter(s -> audience == null || !s.equals(Clients.RegistrationScope)).toList());
    long issuedAt = request.t3().toEpochSecond();
    return new IssuedToken(request.t2().toString(), client.clientId(), client.tokenSubject(), scope, issuedAt, issuedAt + lifetime.toSeconds(), client.claims(), jkt(request.t1().proof()), audience, null);
  }

  /// The thumbprint the access token is bound to, of the key of the DPoP proof of its request, or null if it had none
  private static String jkt(DPoPProof proof) {
    return proof != null ? proof.jkt() : null;
  }

}
