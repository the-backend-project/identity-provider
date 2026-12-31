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
import static java.nio.charset.StandardCharsets.UTF_8;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventLog;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.IdEntityType;
import com.github.thxmasj.backend.core.Severity;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.StateMachine.ProcessResult;
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.identityprovider.Clients.Registration;
import com.github.thxmasj.backend.identityprovider.Replies.Redirect;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import com.nimbusds.jwt.JWTClaimsSet;
import java.net.URI;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

/// Sign-in with the OpenID Connect authorization code flow. Every authorization request is an entity of its own, which
/// records the request of the client, the user who signed in, and the redemption of the code issued to the client.
///
/// Users sign in with one of the upstream OpenID Connect providers, see [Upstream], to which they are redirected when
/// the request is started here. The provider is the one the request chose, or the only one. The entity id of the authorization is the `state` given the upstream provider, so the user returning from it
/// is routed to the authorization. The user returns to the callback, where an [UpstreamSignIn] redeems the code of the
/// upstream provider by an at-most-once outbox request, with its code and tokens masked in the event log, and passes
/// the user it signed in on to the authorization. The code issued to the client is generated
/// for the request, and only its hash enters the event log, as an id of the authorization, so the token endpoint finds
/// the authorization by it. The code itself is only in the redirect to the client, which the event log masks.
///
/// A public client, which has no secret, must send a PKCE challenge, which binds the code to the request it made.
///
/// A code redeemed by a client of the refresh token grant gets a refresh token too, and the authorization is then the
/// family of the refresh tokens of the sign-in: it records the hash of each refresh token issued, which is an id of the
/// authorization, so that the token endpoint finds it by the refresh token, as it finds it by the code. Each refresh
/// issues the next refresh token and uses up the one before, RFC 9700 section 4.14.2, and a refresh token used again
/// revokes the family, as one of the two parties holding it is not the client.
public interface Authorizations {

  /// How long an authorization code is valid, RFC 6749 section 4.1.2
  Duration CodeLifetime = Duration.ofSeconds(60);

  /// The scopes of OpenID Connect a client may request. Other scopes are ignored, OpenID Connect Core section 3.1.2.1.
  List<String> SupportedScopes = List.of("openid", "email", "profile");

  EntityType Authorization = EntityType.of("Authorization", UUID.fromString("7ff5bfea-81ed-4e10-aa73-e80e69884814"), Authorizations::authorizationTransitions);

  enum States implements State {
    /// The request of a client of a Client ID Metadata Document whose host isn't trusted, waiting for the user to
    /// allow the client
    AwaitingConsent,
    Authenticating,
    CodeIssued,
    Redeemed,
    /// The code was redeemed with a refresh token, which the client may refresh the tokens with
    Refreshable,
    /// A refresh token of the family was used again, so none of them is accepted any more
    Revoked,
    Refused,
    Failed
  }

  /// An authorization request of RFC 6749 section 4.1.1, as parsed from the query of the request. A request with a
  /// problem which the client is to be told about by a redirect has the error of RFC 6749 section 4.1.2.1.
  ///
  /// @param scope         the requested scope, or null
  /// @param codeChallenge the PKCE challenge of RFC 7636, with the method S256, or null
  /// @param upstream      the id of the upstream provider the user signs in with, or null for the only one, see
  ///                      [Upstream#id()]
  /// @param resource      the resource of the client the access token is for, RFC 8707, or null for none
  /// @param trust         how far the host of a client id which is the URL of a Client ID Metadata Document is trusted,
  ///                      [#Trusted], [#ConsentRequired] or [#NotAllowed], or null for a registered client
  record Request(
      String clientId,
      String redirectUri,
      String scope,
      String state,
      String nonce,
      String codeChallenge,
      String error,
      String errorDescription,
      String upstream,
      String resource,
      String trust
  ) {}

  /// The host of the client id of a Client ID Metadata Document is trusted: its users sign in without being asked
  String Trusted = "trusted";
  /// The host of the client id of a Client ID Metadata Document isn't trusted: its users are asked to allow the client
  /// before they sign in
  String ConsentRequired = "consent";
  /// The host of the client id of a Client ID Metadata Document may not identify clients: its document isn't fetched
  String NotAllowed = "not_allowed";

  /// What a user is asked to allow a client of a Client ID Metadata Document whose host isn't trusted: the name the
  /// document gives it, if any, and the host of its client id, which is all that tells who the client is, as anyone can
  /// publish a document, draft-ietf-oauth-client-id-metadata-document section 8.5
  ///
  /// @param loopback     whether the user is redirected back to a program on the user's own machine, which any program
  ///                     there may be, as it publishes nothing
  /// @param redirectHost the host the code is sent to, with its port if it isn't 443, if it isn't the host of the
  ///                     client id nor the loopback, or null: the document may send the code anywhere, e.g. a document
  ///                     on a host which serves the files of its users has the code sent to another host of its own
  /// @param resource     the resource the client gets access tokens for as the user, or null for none but the
  ///                     identity provider's own
  record ConsentPrompt(String clientName, String host, boolean loopback, String redirectHost, String resource) {

    /// The prompt with what is known once the request is checked: the host of its redirect URI, which is registered, if
    /// it isn't that of the client id nor the loopback, and its resource
    ConsentPrompt checked(String redirectUri, String resource) {
      String redirectHost = hostOf(redirectUri);
      return new ConsentPrompt(clientName, host, loopback, loopback || redirectHost.equalsIgnoreCase(host) ? null : redirectHost, resource);
    }

  }

  /// An authorization request of a client of a Client ID Metadata Document, with the registration of its document, as
  /// the metadata document fetch passes it on
  record DocumentClient(Request request, Registration registration) {}

  /// An authorization request whose client is found, to be checked
  ///
  /// @param consent what the user is to be asked to allow, or null if the user signs in without being asked
  record Checking(Request request, UUID authorization, Registration registration, ConsentPrompt consent) {

    Checking withResource(String resource) {
      return new Checking(Authorizations.withResource(request, resource), authorization, registration, consent);
    }

  }

  /// An authorization request waiting for the user to allow its client
  ///
  /// @param started   the request as it is started once the user allows the client
  /// @param tokenHash the hash of the token of the consent page, which the answer must have, so that only the page shown
  ///                  can answer, of which only the hash is stored
  record Consent(Started started, ConsentPrompt prompt, String tokenHash) {}

  /// An answer to the consent page after the authorization has left [States#AwaitingConsent], e.g. by a user who clicked
  /// twice, whose browser shows the response of the last answer
  ///
  /// @param consent the consent requested, or null if the authorization never asked for it
  /// @param repeat  the reply to the first answer, again, if the answer is the same and can be repeated, or null
  record LateAnswer(String tokenHash, Consent consent, Reply repeat) {}

  /// An authorization request with a valid client and redirect URI, for which the user is to sign in
  ///
  /// @param scope    the scope granted: the scopes of OpenID Connect requested
  /// @param upstream the id of the upstream provider the user signs in with, or null for the only one
  /// @param resource the resource of the client the access token is for, which is that of a client, or null for none
  record Started(String clientId, String redirectUri, String scope, String state, String nonce, String codeChallenge, String upstream, String resource) {}

  /// An authorization request refused or failed
  ///
  /// @param error       an error code of RFC 6749 section 4.1.2.1
  /// @param redirectUri where the client is told about the error, or null if it can't be redirected to, as the client
  ///                    or the redirect URI is invalid
  record Refusal(String clientId, String error, String description, String redirectUri, String state) {}

  /// A user signed in with an upstream provider
  ///
  /// @param subject  the `sub` of the user, made from the `sub` at the upstream provider by [Upstream#subject(String)]
  /// @param authTime when the user signed in, in seconds since the epoch, or null if the upstream provider did not tell
  record User(String subject, String email, Boolean emailVerified, String name, Long authTime) {}

  /// The user signed in, and the code generated for the client, of which only the hash is stored
  record SignIn(User user, String codeHash, String code) {}

  /// @param authTime when the user signed in, in seconds since the epoch
  /// @param issuedAt when the code was issued, in seconds since the epoch
  record Authenticated(User user, String codeHash, long authTime, long issuedAt) {}

  /// The user failed to sign in with the upstream provider, e.g. by cancelling
  ///
  /// @param error an error code of RFC 6749 section 4.1.2.1, which the client is redirected with
  record Failure(String error, String description) {}

  /// The code redeemed by a token request
  ///
  /// @param tokenRequest the entity id of the token request
  record Redemption(String tokenRequest, String clientId) {}

  /// What a redeemed code was issued for
  record Granted(Started request, Authenticated authentication) {}

  /// A refresh token issued, of which only the hash is stored
  ///
  /// @param tokenRequest the entity id of the token request it was issued to
  /// @param hash         the hash of the refresh token
  /// @param jkt          the thumbprint of the key the refresh token is bound to by DPoP, which a refresh must prove, or
  ///                     null if it is not bound
  /// @param issuedAt     when it was issued, in seconds since the epoch
  record RefreshToken(String tokenRequest, String hash, String jkt, long issuedAt) {}

  /// The family of refresh tokens of a sign-in, as a token request refreshing with one of them finds it
  ///
  /// @param granted the request and the sign-in of the user the family is of
  /// @param current the last refresh token issued, the only one which may be used
  record Family(Granted granted, RefreshToken current) {}

  /// Why the refresh tokens of a family are revoked
  ///
  /// @param tokenRequest the entity id of the token request which revoked them
  record Revocation(String tokenRequest, String reason) {}

  EventType<Request, Void> AuthorizationRequested = EventType.of(
      "Authorization requested",
      UUID.fromString("517ed1d7-3700-4db5-a71d-328e18fe2702"),
      DataType.json(Request.class),
      DataType.none()
  );
  EventType<Started, Started> AuthorizationStarted = EventType.of(
      "Authorization started",
      UUID.fromString("a9a648d7-8701-453f-8d1c-7093a269ac85"),
      DataType.json(Started.class)
  );
  EventType<Refusal, Refusal> AuthorizationRefused = EventType.of(
      "Authorization refused",
      UUID.fromString("cade7e8d-d230-4e92-adc6-67cf9fa03fda"),
      DataType.json(Refusal.class)
  );
  /// An authorization request for a resource of a client which may use the authorization code grant. Never stored, as
  /// it chooses the transition of the outcome, by whether the resource is that of a client.
  EventType<Checking, Void> AuthorizationForResourceRequested = EventType.of(
      "Authorization for resource requested",
      UUID.fromString("6e9a2c5f-1b84-4d37-a9e0-3f7c5b1d8e46"),
      DataType.unknown(),
      DataType.none()
  );
  /// An authorization request which names no resource, of a client with a default resource, for which it is. Never
  /// stored, as it chooses the transition of the outcome, by whether the default resource is that of a client.
  EventType<Checking, Void> AuthorizationForDefaultResourceRequested = EventType.of(
      "Authorization for default resource requested",
      UUID.fromString("348ef6e2-ed43-4248-8249-96518b2da329"),
      DataType.unknown(),
      DataType.none()
  );
  /// An authorization request of a client of a Client ID Metadata Document, as the metadata document fetch passes it on
  /// with the registration of the document. Never stored, as it chooses the transition of the outcome.
  EventType<DocumentClient, Void> AuthorizationOfDocumentClientRequested = EventType.of(
      "Authorization of document client requested",
      UUID.fromString("5c1e8a3f-7d24-4b96-a0e5-2f9b6d4c8a13"),
      DataType.unknown(),
      DataType.none()
  );
  /// An authorization request whose client is found, registered or of a metadata document. Never stored, as it chooses
  /// the transition of the outcome.
  EventType<Checking, Void> AuthorizationOfClientRequested = EventType.of(
      "Authorization of client requested",
      UUID.fromString("e8a4c2f1-9b37-4d50-86e3-1a7f5c9d2b64"),
      DataType.unknown(),
      DataType.none()
  );
  /// An authorization request which is valid, to be started, or to wait for the user to allow its client. Never
  /// stored, as it chooses the transition of the outcome.
  EventType<Checking, Void> AuthorizationChecked = EventType.of(
      "Authorization checked",
      UUID.fromString("2d7f9b4e-6a13-4c85-b0f2-8e3a5d1c7f96"),
      DataType.unknown(),
      DataType.none()
  );
  /// The user is asked to allow a client of a Client ID Metadata Document whose host isn't trusted
  EventType<Checking, Consent> ConsentRequested = EventType.of(
      "Consent requested",
      UUID.fromString("9a3c7e1d-4f28-4b65-a8d0-6e2b5c9f1a47"),
      DataType.unknown(),
      DataType.json(Consent.class)
  );
  /// The user allowed the client, with the hash of the token of the answer, which starts the request if it is that of
  /// the page shown. Never stored, as the outcome is.
  EventType<String, Void> ConsentGiven = EventType.of(
      "Consent given",
      UUID.fromString("4f8b2d6a-1c95-4e37-9a0f-7d3e5b8c2a61"),
      DataType.string(),
      DataType.none()
  );
  /// The user didn't allow the client, with the hash of the token of the answer, which tells the client so if it is
  /// that of the page shown. Never stored, as the outcome is.
  EventType<String, Void> ConsentDenied = EventType.of(
      "Consent denied",
      UUID.fromString("c6e1a9f4-2b87-4d03-b5e8-3f7a1d9c6b25"),
      DataType.string(),
      DataType.none()
  );
  /// An answer to the consent page with another token than that of the page shown, e.g. made up by someone who knows
  /// the authorization, which is refused, and leaves the authorization waiting for the user's answer
  EventType<Refusal, Refusal> ConsentAnswerRefused = EventType.of(
      "Consent answer refused",
      UUID.fromString("7b3e9f1a-5d42-4c86-a0e7-2c8f6b1d4e93"),
      DataType.json(Refusal.class)
  );
  /// The answer to the consent page repeated, e.g. by a user who clicked twice, with the reply to the first answer, as
  /// the browser shows the response of the last: the redirect to the upstream provider again, as the authorization
  /// still waits for the user to sign in, or the redirect to the client with `access_denied`
  EventType<LateAnswer, Started> ConsentAnsweredAgain = EventType.of(
      "Consent answered again",
      UUID.fromString("8d4c4921-ff67-474d-a6b3-dfb38530247f"),
      DataType.unknown(),
      DataType.json(Started.class)
  );
  /// An answer to the consent page which can't be repeated, as it is another than the first, or the user has signed in
  /// since, which is answered with an error page
  EventType<Refusal, Refusal> ConsentAlreadyAnswered = EventType.of(
      "Consent already answered",
      UUID.fromString("df77dddc-05d4-451a-9356-2172a17f7f3d"),
      DataType.json(Refusal.class)
  );
  EventType<Refusal, Refusal> AuthorizationErrorReturned = EventType.of(
      "Authorization error returned",
      UUID.fromString("f8c88b2c-e9c9-4067-98a0-7ff11b000568"),
      DataType.json(Refusal.class)
  );
  EventType<SignIn, Authenticated> UserAuthenticated = EventType.of(
      "User authenticated",
      UUID.fromString("b323f8e3-faa4-46f7-aa1b-1d5501fdc28c"),
      DataType.json(SignIn.class),
      DataType.json(Authenticated.class)
  );
  EventType<Failure, Failure> UserAuthenticationFailed = EventType.of(
      "User authentication failed",
      UUID.fromString("89b7566c-0f9b-4133-8560-7a34508e55ee"),
      DataType.json(Failure.class)
  );
  /// The request started, looked up by the sign-in of the user returning to the callback of an upstream provider, which
  /// is completed only at the callback of the provider the request chose
  EventType.NotStored<Void, Started> AuthorizationLookedUp = EventType.notStored(
      "Authorization looked up",
      UUID.fromString("7ad9635c-3c2a-48c5-b783-e0cc4d664adb"),
      DataType.none(),
      DataType.json(Started.class)
  );
  /// What a code was issued for, looked up by a token request before it redeems the code, so that a client can't use
  /// up the code of another, and so that the redemption is decided before it is recorded
  EventType.NotStored<Void, Granted> CodeLookedUp = EventType.notStored(
      "Code looked up",
      UUID.fromString("6a7aaeea-46a9-4bc6-a78c-402ef8b92047"),
      DataType.none(),
      DataType.json(Granted.class)
  );
  EventType<Redemption, Granted> CodeRedeemed = EventType.of(
      "Code redeemed",
      UUID.fromString("f1566478-42a9-4a09-8f10-3e4319826bad"),
      DataType.json(Redemption.class),
      DataType.json(Granted.class)
  );

  /// The code redeemed by a token request whose tokens are issued with a refresh token, the first of the family
  EventType<RefreshToken, RefreshToken> CodeRedeemedWithRefreshToken = EventType.of(
      "Code redeemed with refresh token",
      UUID.fromString("3b7e1d94-8c25-4f60-a9d3-6e0f2b8c5a17"),
      DataType.json(RefreshToken.class)
  );
  /// What a code redeemed with a refresh token was issued for, looked up by a token request which redeems the code
  /// again. The tokens issued for the code are revoked then, RFC 6749 section 4.1.2, as one of the two clients redeeming
  /// it may have stolen it.
  EventType.NotStored<Void, Family> RedeemedCodeLookedUp = EventType.notStored(
      "Redeemed code looked up",
      UUID.fromString("7d2f4b8e-3a61-4c95-8e07-b5c1d9a6f243"),
      DataType.none(),
      DataType.json(Family.class)
  );
  /// The family looked up by a token request refreshing with one of its refresh tokens, which checks it before it uses
  /// the refresh token up, so that a client can't use up the refresh tokens of another
  EventType.NotStored<Void, Family> RefreshTokenLookedUp = EventType.notStored(
      "Refresh token looked up",
      UUID.fromString("c94a2e6b-1f73-4d58-b0e2-7a5d3c9f1e84"),
      DataType.none(),
      DataType.json(Family.class)
  );
  /// The next refresh token of the family, issued by a refresh, which uses up the one before
  EventType<RefreshToken, RefreshToken> TokenRefreshed = EventType.of(
      "Token refreshed",
      UUID.fromString("5e8f3a1c-6d24-4b97-8e0a-2c7b9d4f6a31"),
      DataType.json(RefreshToken.class)
  );
  /// A refresh token of the family was used again
  EventType<Revocation, Revocation> RefreshTokensRevoked = EventType.of(
      "Refresh tokens revoked",
      UUID.fromString("a2d6c9e3-4b18-4f75-9c0e-8f1a3b5d7e62"),
      DataType.json(Revocation.class)
  );

  /// The hash of the code issued for an authorization, which is its id
  EventType<String, String> CodeClaimed = EventType.of(
      "Code claimed",
      UUID.fromString("914c9ed3-4262-4206-8f26-5afad478d267"),
      DataType.string()
  );
  /// The hash of a refresh token of the family of an authorization, which is an id of it, one for each refresh token
  /// issued. They are kept for good, as id events are, so that one used again is still found, and revokes the family.
  EventType<String, String> RefreshTokenClaimed = EventType.of(
      "Refresh token claimed",
      UUID.fromString("e6b1f8d2-7a39-4c05-b4e8-1d9c6a2f3b70"),
      DataType.string()
  );
  /// The ids of an authorization which a token request finds it by: the hash of its code, and those of the refresh
  /// tokens of its family, which it claims as the events of the entity with its entity id
  IdEntityType Codes = IdEntityType.of("Codes", UUID.fromString("a5b6d5e7-e5e9-4b16-9d7b-bd08c596bdd0"), CodeClaimed, RefreshTokenClaimed);

  private static Map<State, List<TransitionModel<?, ?>>> authorizationTransitions() {
    return Map.of(
        Begin, List.of(
            onEvent(AuthorizationRequested).to(States.Authenticating)
                .assemble(c -> tuple(c.input(), c.log().entityId()))
                .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.t1().clientId()))
                // An invalid client or redirect URI is not redirected to, RFC 6749 section 4.1.2.1. isRejected()
                // marks a rejected read as handled.
                .when(d -> d.t2().isRejected() || !d.t2().isAccepted()).then(
                    refuse(),
                    d -> new Refusal(d.t1().t1().clientId(), "invalid_request", "The client is unknown", null, null)
                )
                .otherwise(clientFound(), d -> new Checking(d.t1().t1(), d.t1().t2(), registration(d.t2()), null)),
            // The client of a metadata document, fetched or cached, whose host may need the user's consent
            onEvent(AuthorizationOfDocumentClientRequested).to(States.Authenticating)
                .assemble(c -> new Checking(c.input().request(), c.log().entityId(), c.input().registration(), consentPrompt(c.input())))
                .otherwise(clientFound(), d -> d)
        ),
        States.AwaitingConsent, List.of(
            onEvent(ConsentGiven).to(States.Authenticating)
                .assemble(c -> tuple(c.input(), c.log().one(ConsentRequested)))
                .when(d -> !isOfPage(d.t1(), d.t2())).then(consentAnswerRefused(), d -> answerRefusal(d.t2()))
                .otherwise(authorizationStarted(), d -> d.t2().started()),
            onEvent(ConsentDenied).to(States.Refused)
                .assemble(c -> tuple(c.input(), c.log().one(ConsentRequested)))
                .when(d -> !isOfPage(d.t1(), d.t2())).then(consentAnswerRefused(), d -> answerRefusal(d.t2()))
                .otherwise(returnError(), d -> {
                  Started started = d.t2().started();
                  return new Refusal(started.clientId(), "access_denied", "The user did not allow the client", started.redirectUri(), started.state());
                })
        ),
        States.Authenticating, List.of(
            // The user is still to sign in, so allowing the client again sends the user to the upstream provider again
            lateAnswer(ConsentGiven, log -> Reply.json(200, started(log.entityId(), log.one(AuthorizationStarted).upstream()))),
            lateAnswer(ConsentDenied),
            onEvent(AuthorizationLookedUp).toSelf().assemble((_, log) -> log.one(AuthorizationStarted)).output(d -> d),
            onEvent(UserAuthenticated).to(States.CodeIssued)
                .assemble(c -> tuple(authenticated(c.input(), c.timestamp().toEpochSecond()), c.log().one(AuthorizationStarted), c.entityId(), c.input().code()))
                .trigger(CodeClaimed).with(d -> d.t1().codeHash()).on(Codes).identifiedBy(d -> newEntityId(d.t3()))
                // The code is in the reply, which is not stored, and the redirect, which the event log masks
                .trigger(Replies.ReplyCreated).with(d -> Reply.json(302, redirect(d.t1().t2().redirectUri(), d.t1().t2().state(), Map.of("code", d.t1().t4())))).on(Request).identifiedBy(entityIdFromSession())
                .output(d -> d.t1().t1().t1()),
            onEvent(UserAuthenticationFailed).to(States.Failed).severity(Severity.Warning)
                .assemble(c -> tuple(c.input(), c.log().one(AuthorizationStarted)))
                .trigger(Replies.ReplyCreated).with(d -> Reply.json(302, error(d.t2().redirectUri(), d.t2().state(), d.t1().error(), d.t1().description()))).on(Request).identifiedBy(entityIdFromSession())
                .output(d -> d.t1().t1())
        ),
        // A code can be redeemed once, whether or not the token request redeeming it succeeds
        States.CodeIssued, List.of(
            lateAnswer(ConsentGiven),
            lateAnswer(ConsentDenied),
            onEvent(CodeLookedUp).toSelf().assemble((_, log) -> new Granted(log.one(AuthorizationStarted), log.one(UserAuthenticated))).output(d -> d),
            onEvent(CodeRedeemed).to(States.Redeemed)
                .assemble((_, log) -> new Granted(log.one(AuthorizationStarted), log.one(UserAuthenticated)))
                .output(d -> d),
            // Redeemed by a client of the refresh token grant, whose tokens are issued with a refresh token
            rotate(CodeRedeemedWithRefreshToken)
        ),
        States.Redeemed, List.of(lateAnswer(ConsentGiven), lateAnswer(ConsentDenied)),
        States.Refreshable, List.of(
            lateAnswer(ConsentGiven),
            lateAnswer(ConsentDenied),
            onEvent(RefreshTokenLookedUp).toSelf().assemble((_, log) -> family(log)).output(d -> d),
            onEvent(RedeemedCodeLookedUp).toSelf().assemble((_, log) -> family(log)).output(d -> d),
            rotate(TokenRefreshed),
            onEvent(RefreshTokensRevoked).to(States.Revoked).severity(Severity.Warning)
                .assembleInput()
                .output(d -> d)
        ),
        States.Revoked, List.of(lateAnswer(ConsentGiven), lateAnswer(ConsentDenied)),
        // A refused authorization which requested consent was refused by the user, who is told the client so again
        States.Refused, List.of(
            lateAnswer(ConsentGiven),
            lateAnswer(ConsentDenied, log -> log.lastIfExists(AuthorizationErrorReturned)
                .map(refusal -> Reply.json(302, error(refusal.redirectUri(), refusal.state(), refusal.error(), refusal.description())))
                .orElse(null))
        ),
        States.Failed, List.of(lateAnswer(ConsentGiven), lateAnswer(ConsentDenied))
    );
  }

  private static Family family(EventLog log) {
    return new Family(
        new Granted(log.one(AuthorizationStarted), log.one(UserAuthenticated)),
        log.lastIfExists(TokenRefreshed).orElseGet(() -> log.one(CodeRedeemedWithRefreshToken))
    );
  }

  /// Issues the next refresh token of the family, whose hash becomes an id of the authorization. It is checked to be
  /// the one of the current refresh token by the lookup of the same session, as a session whose events conflict with
  /// those of another, stored meanwhile, is calculated again from the lookup: of two refreshes with the same refresh
  /// token at the same time, the second finds it used, and revokes the family.
  private static TransitionModel<RefreshToken, RefreshToken> rotate(EventType<RefreshToken, RefreshToken> eventType) {
    return onEvent(eventType).to(States.Refreshable)
        .assemble(c -> tuple(c.input(), c.entityId()))
        .trigger(RefreshTokenClaimed).with(d -> d.t1().hash()).on(Codes).identifiedBy(d -> entityId(d.t2(), CreateIfNotExists))
        .output(d -> d.t1().t1());
  }

  /// Checks an authorization request whose client is found
  private static TransitionModel<Checking, Void> clientFound() {
    return onEvent(AuthorizationOfClientRequested).to(States.Authenticating)
        .assembleInput()
        .when(d -> !d.registration().redirectsTo(d.request().redirectUri())).then(
            refuse(),
            d -> new Refusal(d.request().clientId(), "invalid_request", "The redirect URI is not registered for the client", null, null)
        )
        // The redirect URI of a client whose host isn't trusted is anyone's, who publishes a document, so it isn't
        // redirected to before the user allows the client, lest the identity provider be an open redirector, RFC 9700
        // section 4.11.2
        .when(d -> d.consent() != null && requestError(d) != null).then(refuse(), d -> withoutRedirect(requestError(d)))
        .when(d -> requestError(d) != null).then(returnError(), Authorizations::requestError)
        // A request which names no resource is for the default resource of the client, if it has one
        .when(d -> d.request().resource() == null && d.registration().defaultResource() != null).then(forDefaultResource(), d -> d.withResource(d.registration().defaultResource()))
        .when(d -> d.request().resource() != null).then(forResource(), d -> d)
        .otherwise(checked(), d -> d);
  }

  /// The error of a request whose client and redirect URI are valid, which the client is told about, or null
  private static Refusal requestError(Checking d) {
    if (d.request().error() != null)
      return refusal(d.request(), d.request().error(), d.request().errorDescription());
    if (!d.registration().grantTypes().contains(Clients.AuthorizationCode))
      return refusal(d.request(), "unauthorized_client", "The client may not use the authorization code grant");
    // A public client has no secret to prove that it is the client the code was issued to, so the code is bound to the
    // client's request by PKCE, RFC 9700 section 2.1.1
    if (d.registration().isPublic() && d.request().codeChallenge() == null)
      return refusal(d.request(), "invalid_request", "A public client must send code_challenge, with code_challenge_method S256");
    return null;
  }

  /// The refusal, answered with an error page rather than told the client at its redirect URI
  private static Refusal withoutRedirect(Refusal refusal) {
    return new Refusal(refusal.clientId(), refusal.error(), refusal.description(), null, null);
  }

  /// Whether an answer to the consent page, by the hash of its token, is of the page shown
  private static boolean isOfPage(String tokenHash, Consent consent) {
    return MessageDigest.isEqual(consent.tokenHash().getBytes(UTF_8), tokenHash.getBytes(UTF_8));
  }

  private static Refusal answerRefusal(Consent consent) {
    return new Refusal(consent.started().clientId(), "invalid_request", "The answer is not of the consent page shown", null, null);
  }

  /// An answer to the consent page after the authorization has left [States#AwaitingConsent], in a state where it is
  /// the same as the first answer if the reply to the first can be repeated: refused if its token isn't that of the
  /// page shown, or the authorization never requested consent, answered as the first answer was if it is the same, and
  /// otherwise with an error page
  ///
  /// @param repeat the reply to the first answer, if the answer is the same, from the event log, or null if it isn't
  private static TransitionModel<String, Void> lateAnswer(EventType<String, Void> answer, Function<EventLog, Reply> repeat) {
    return onEvent(answer).toSelf()
        .assemble(c -> {
          Consent consent = c.log().lastIfExists(ConsentRequested).orElse(null);
          return new LateAnswer(c.input(), consent, consent != null ? repeat.apply(c.log()) : null);
        })
        .when(d -> !isOfPage(d)).then(consentAnswerRefused(), Authorizations::answerRefusal)
        .when(d -> d.repeat() != null).then(consentAnsweredAgain(), d -> d)
        .otherwise(consentAlreadyAnswered(), Authorizations::alreadyAnswered);
  }

  /// An answer to the consent page after the authorization has left [States#AwaitingConsent], in a state where no
  /// answer can be repeated: refused as above, and otherwise answered with an error page
  private static TransitionModel<String, Void> lateAnswer(EventType<String, Void> answer) {
    return onEvent(answer).toSelf()
        .assemble(c -> new LateAnswer(c.input(), c.log().lastIfExists(ConsentRequested).orElse(null), null))
        .when(d -> !isOfPage(d)).then(consentAnswerRefused(), Authorizations::answerRefusal)
        .otherwise(consentAlreadyAnswered(), Authorizations::alreadyAnswered);
  }

  /// Whether a late answer is of the page shown, which the authorization requested consent with
  private static boolean isOfPage(LateAnswer answer) {
    return answer.consent() != null && isOfPage(answer.tokenHash(), answer.consent());
  }

  private static Refusal answerRefusal(LateAnswer answer) {
    return answer.consent() != null ?
        answerRefusal(answer.consent()) :
        new Refusal(null, "invalid_request", "The authorization has no consent page", null, null);
  }

  private static Refusal alreadyAnswered(LateAnswer answer) {
    return new Refusal(answer.consent().started().clientId(), "invalid_request", "The consent page has been answered already", null, null);
  }

  private static TransitionModel<LateAnswer, Started> consentAnsweredAgain() {
    return onEvent(ConsentAnsweredAgain).toSelf()
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(LateAnswer::repeat).on(Request).identifiedBy(entityIdFromSession())
        .output(d -> d.t1().consent().started());
  }

  private static TransitionModel<Refusal, Refusal> consentAlreadyAnswered() {
    return onEvent(ConsentAlreadyAnswered).toSelf()
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(400, d.error(), d.description())).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// An answer refused, which is answered with an error page, and is a warning, as it may be an attempt to answer for
  /// the user
  private static TransitionModel<Refusal, Refusal> consentAnswerRefused() {
    return onEvent(ConsentAnswerRefused).toSelf().severity(Severity.Warning)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(400, d.error(), d.description())).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// Starts a valid request, or asks the user to allow its client first, if its host isn't trusted
  private static TransitionModel<Checking, Void> checked() {
    return onEvent(AuthorizationChecked).to(States.Authenticating)
        .assembleInput()
        .when(d -> d.consent() != null).then(consentRequested(), d -> d)
        .otherwise(authorizationStarted(), d -> started(d.request()));
  }

  /// The user is shown the consent page by the response creator, which sends the user's answer to the authorization.
  /// The token of the page is generated here, and only its hash is stored: the token is in the reply, which is not
  /// stored, and the page, which the event log masks.
  private static TransitionModel<Checking, Consent> consentRequested() {
    return onEvent(ConsentRequested).to(States.AwaitingConsent)
        .assemble(c -> {
          String token = Secrets.generate();
          // The redirect URI as it is checked, registered for the client, and the resource as it is checked, or the
          // client's default, which the user is told the client gets access to
          ConsentPrompt prompt = c.input().consent().checked(c.input().request().redirectUri(), c.input().request().resource());
          return tuple(new Consent(started(c.input().request()), prompt, Secrets.hash(token)), c.log().entityId(), token);
        })
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(200, consent(d.t2(), d.t1().prompt(), d.t3()))).on(Request).identifiedBy(entityIdFromSession())
        .output(d -> d.t1().t1());
  }

  /// What the user is asked to allow, if the request is of a client of a metadata document whose host isn't trusted
  private static ConsentPrompt consentPrompt(DocumentClient client) {
    if (!ConsentRequired.equals(client.request().trust()))
      return null;
    return new ConsentPrompt(
        client.registration().clientName(),
        hostOf(client.request().clientId()),
        Clients.isLoopbackRedirectUri(client.request().redirectUri()),
        // The redirect URI and the resource are checked, and the resource given the default of the client, before the
        // user is asked, which adds them, see ConsentPrompt#checked: the redirect URI may be anything until then
        null,
        null
    );
  }

  /// The host of a client id or redirect URI, with its port if it isn't the default one of https, 443, as the server on
  /// another port of a host may be another party's
  private static String hostOf(String url) {
    URI uri = URI.create(url);
    return uri.getPort() == -1 || uri.getPort() == 443 ? uri.getHost() : uri.getHost() + ":" + uri.getPort();
  }

  /// The reply to a request waiting for the user's consent, which the response creator makes the consent page of
  private static Map<String, Object> consent(UUID authorization, ConsentPrompt prompt, String token) {
    var consent = new LinkedHashMap<String, Object>();
    if (prompt.clientName() != null)
      consent.put("client_name", prompt.clientName());
    consent.put("host", prompt.host());
    consent.put("loopback", prompt.loopback());
    if (prompt.redirectHost() != null)
      consent.put("redirect_host", prompt.redirectHost());
    if (prompt.resource() != null)
      consent.put("resource", prompt.resource());
    var reply = new LinkedHashMap<String, Object>();
    reply.put("authorization", authorization.toString());
    reply.put("consent", consent);
    reply.put("token", token);
    return reply;
  }

  /// The user is redirected to the upstream provider by the response creator, with the authorization as state
  private static TransitionModel<Started, Started> authorizationStarted() {
    return onEvent(AuthorizationStarted).to(States.Authenticating)
        .assemble(c -> tuple(c.input(), c.log().entityId()))
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(200, started(d.t2(), d.t1().upstream()))).on(Request).identifiedBy(entityIdFromSession())
        .output(d -> d.t1().t1());
  }

  /// Starts a request for a resource, which must be that of a client, RFC 8707 section 2
  private static TransitionModel<Checking, Void> forResource() {
    return onEvent(AuthorizationForResourceRequested).to(States.Authenticating)
        .assembleInput()
        .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(Clients.ResourceClaimed, d.request().resource()))
        // isRejected() marks a rejected read of an unknown resource as handled
        .when(d -> isUnknown(d.t2()) && d.t1().consent() != null).then(
            refuse(),
            d -> withoutRedirect(refusal(d.t1().request(), "invalid_target", "The resource is unknown"))
        )
        .when(d -> isUnknown(d.t2())).then(
            returnError(),
            d -> refusal(d.t1().request(), "invalid_target", "The resource is unknown")
        )
        .otherwise(checked(), Tuple2::t1);
  }

  /// Starts a request for the default resource of the client, which must be that of a client
  private static TransitionModel<Checking, Void> forDefaultResource() {
    return onEvent(AuthorizationForDefaultResourceRequested).to(States.Authenticating)
        .assembleInput()
        .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(Clients.ResourceClaimed, d.request().resource()))
        // isRejected() marks a rejected read of an unknown resource as handled
        .when(d -> isUnknown(d.t2()) && d.t1().consent() != null).then(
            refuse(),
            d -> withoutRedirect(refusal(d.t1().request(), "invalid_target", "The default resource of the client is unknown"))
        )
        .when(d -> isUnknown(d.t2())).then(
            returnError(),
            d -> refusal(d.t1().request(), "invalid_target", "The default resource of the client is unknown")
        )
        .otherwise(checked(), Tuple2::t1);
  }

  private static Request withResource(Request request, String resource) {
    return new Request(request.clientId(), request.redirectUri(), request.scope(), request.state(), request.nonce(), request.codeChallenge(), request.error(), request.errorDescription(), request.upstream(), resource, request.trust());
  }

  /// A request with an invalid client or redirect URI, which is answered with an error page. As many of them may be
  /// an attempt to find the clients, each is a warning.
  private static TransitionModel<Refusal, Refusal> refuse() {
    return onEvent(AuthorizationRefused).to(States.Refused).severity(Severity.Warning)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(400, d.error(), d.description())).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// A request the client is told about by a redirect with the error
  private static TransitionModel<Refusal, Refusal> returnError() {
    return onEvent(AuthorizationErrorReturned).to(States.Refused)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.json(302, error(d.redirectUri(), d.state(), d.error(), d.description()))).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  private static Refusal refusal(Request request, String error, String description) {
    return new Refusal(request.clientId(), error, description, request.redirectUri(), request.state());
  }

  /// Whether the client looked up is unknown. isRejected() marks a rejected read as handled.
  private static boolean isUnknown(ProcessResult<Registration> result) {
    return result.isRejected() || !result.isAccepted();
  }

  private static Registration registration(ProcessResult<Registration> result) {
    return result.accepted().event().getUnmarshalledData();
  }

  /// The request with the scope granted: the scopes of OpenID Connect requested, in the order requested
  private static Started started(Request request) {
    List<String> scopes = Scopes.parse(request.scope()).stream().filter(SupportedScopes::contains).toList();
    return new Started(request.clientId(), request.redirectUri(), Scopes.format(scopes), request.state(), request.nonce(), request.codeChallenge(), request.upstream(), request.resource());
  }

  /// The reply to an authorization started, which the response creator redirects the user to the upstream provider by
  private static Map<String, String> started(UUID authorization, String upstream) {
    var reply = new LinkedHashMap<String, String>();
    reply.put("authorization", authorization.toString());
    if (upstream != null)
      reply.put("upstream", upstream);
    return reply;
  }

  private static Authenticated authenticated(SignIn signIn, long now) {
    long authTime = signIn.user().authTime() != null ? signIn.user().authTime() : now;
    return new Authenticated(signIn.user(), signIn.codeHash(), authTime, now);
  }

  private static Redirect error(String redirectUri, String state, String error, String description) {
    var parameters = new LinkedHashMap<String, String>();
    parameters.put("error", error);
    if (description != null)
      parameters.put("error_description", description);
    return redirect(redirectUri, state, parameters);
  }

  /// A redirect to the client with the parameters and the state of its request, if it had one
  private static Redirect redirect(String redirectUri, String state, Map<String, String> parameters) {
    var all = new LinkedHashMap<>(parameters);
    if (state != null)
      all.put("state", state);
    return new Redirect(redirectUri, all);
  }

  /// The errors of an upstream provider passed on to the client, RFC 6749 section 4.1.2.1 and OpenID Connect Core
  /// section 3.1.2.6. Others are passed on as `server_error`.
  Set<String> upstreamErrors = Set.of(
      "access_denied", "temporarily_unavailable", "interaction_required", "login_required", "account_selection_required", "consent_required"
  );

  /// The user returning to the callback of an upstream provider
  ///
  /// @param upstream      the id of the upstream provider of the callback, or null for the only one
  /// @param authorization the entity id of the authorization, the `state` of the upstream provider
  /// @param upstreamCode  the code of the upstream provider, or null if the user didn't sign in
  /// @param upstreamError the error of the upstream provider, or null
  /// @param secret        the secret of the sign-in, from the cookie of the browser it was started in
  record Callback(String upstream, UUID authorization, String upstreamCode, String upstreamError, String secret) {}

  /// The code of the upstream provider dispatched to be redeemed, of which only the authorization and the nonce are
  /// stored
  ///
  /// @param upstream the id of the upstream provider the code is redeemed at, or null for the only one
  /// @param nonce    the nonce the ID token must have, derived from the secret, which the response of the token request
  ///                 is verified against, as the secret isn't stored
  record Redeeming(String upstream, UUID authorization, String nonce, String upstreamCode, String secret) {

    /// The redemption as stored, without the code and the secret
    Redeeming stored() {
      return new Redeeming(upstream, authorization, nonce, null, null);
    }

  }

  /// What the upstream provider said: that the user signed in, that the user didn't, or neither, if its response was
  /// invalid
  record Outcome(UUID authorization, SignIn signIn, Failure failure) {}

  enum SignInStates implements State {Redeeming, Redeemed}

  /// The user returned from the upstream provider. It is never stored, as one of its outcomes always is.
  EventType<Callback, Void> CallbackReceived = EventType.of(
      "Callback received",
      UUID.fromString("4e1b7c9a-2d5f-4a83-b6e0-9c3f1a7d5e28"),
      DataType.json(Callback.class),
      DataType.none()
  );
  /// The code of the upstream provider dispatched to be redeemed by an at-most-once outbox request
  EventType<Redeeming, Redeeming> UpstreamCodeRedemptionRequested = EventType.of(
      "Upstream code redemption requested",
      UUID.fromString("7c2e9a4f-1b6d-4f83-a5c0-8e3d2b7f1a64"),
      DataType.json(Redeeming.class)
  );
  /// The response of the upstream provider to the token request, as the outbox tells it, with the tokens of the user.
  /// It is never stored, as one of its outcomes always is.
  EventType<String, Void> UpstreamTokenReceived = EventType.of(
      "Upstream token received",
      UUID.fromString("e4a1c7d3-9f2b-4e65-b8d0-3a6f1c9e5b27"),
      DataType.string(),
      DataType.none()
  );
  /// The token request failed, e.g. as the upstream provider refused the code or couldn't be reached
  EventType<Void, Void> UpstreamTokenRequestFailed = EventType.of(
      "Upstream token request failed",
      UUID.fromString("2f8b5d1e-6c3a-4b97-9e04-7d1a5c8f3b62")
  );
  EventType<Outcome, Void> UpstreamUserSignedIn = EventType.of(
      "Upstream user signed in",
      UUID.fromString("b8d2f6a4-1e9c-4b57-8a3d-5f0c7e2b9a16"),
      DataType.json(Outcome.class),
      DataType.none()
  );
  EventType<Outcome, Void> UpstreamSignInFailed = EventType.of(
      "Upstream sign-in failed",
      UUID.fromString("6c3a9e1f-7b4d-4c20-9f5e-2a8d6b1c4e73"),
      DataType.json(Outcome.class),
      DataType.none()
  );
  EventType<Void, Void> SignInPassedOn = EventType.of("Sign-in passed on", UUID.fromString("d5f1a8c3-9e2b-4d76-a4c0-7b3e1f9d2a58"));
  /// The sign-in can't be passed on, as the response of the upstream provider is invalid, or the authorization is
  /// unknown or no longer waits for the user
  EventType<Void, Void> SignInUnanswerable = EventType.of("Sign-in unanswerable", UUID.fromString("2a7e4c1b-8f3d-4e95-b6a2-0d9c5f7e1b34"));

  /// The user of the claims of the ID token of an upstream provider, with the subject the provider gives its users. The
  /// upstream provider's code and tokens never enter the event log, only these claims. A claim of an unexpected type doesn't fail the sign-in: an `email` or `name` that isn't a
  /// string is left out, and `email_verified` is true only as the boolean `true` or the string `"true"`, which some
  /// providers, such as Apple, send.
  static User user(Upstream upstream, JWTClaimsSet claims) {
    return new User(
        claims.getSubject() != null ? upstream.subject(claims.getSubject()) : null,
        claims.getClaim("email") instanceof String email ? email : null,
        switch (claims.getClaim("email_verified")) {
          case null -> null;
          case Boolean verified -> verified;
          case Object verified -> verified.equals("true");
        },
        claims.getClaim("name") instanceof String name ? name : null,
        claims.getClaim("auth_time") instanceof Number authTime ? authTime.longValue() : null
    );
  }

}
