package com.github.thxmasj.backend.identityprovider;

import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.outbox.HttpOutbox;
import static com.github.thxmasj.backend.core.EntityType.Begin;
import static com.github.thxmasj.backend.core.EntitySelector.entityId;
import static com.github.thxmasj.backend.core.EntitySelector.entityIdFromSession;
import static com.github.thxmasj.backend.core.EntitySelector.newEntityId;
import static com.github.thxmasj.backend.core.TransitionModelBuilder.WithEvent.onEvent;
import static com.github.thxmasj.backend.core.Tuples.tuple;
import static com.github.thxmasj.backend.http.inbox.HttpInbox.Request;
import static com.github.thxmasj.backend.identityprovider.Authorizations.Authorization;
import static com.github.thxmasj.backend.identityprovider.Authorizations.AuthorizationLookedUp;
import static com.github.thxmasj.backend.identityprovider.Authorizations.CallbackReceived;
import static com.github.thxmasj.backend.identityprovider.Authorizations.SignInPassedOn;
import static com.github.thxmasj.backend.identityprovider.Authorizations.SignInUnanswerable;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UpstreamCodeRedemptionRequested;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UpstreamSignInFailed;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UpstreamTokenReceived;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UpstreamTokenRequestFailed;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UpstreamUserSignedIn;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UserAuthenticated;
import static com.github.thxmasj.backend.identityprovider.Authorizations.UserAuthenticationFailed;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.stream.Collectors.toMap;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.core.Validated;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.Masking;
import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.transport.outbox.AtMostOnce;
import com.github.thxmasj.backend.transport.outbox.AtMostOnceDispatcher;
import com.github.thxmasj.backend.transport.outbox.DispatchContext;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.identityprovider.Authorizations.Callback;
import com.github.thxmasj.backend.identityprovider.Authorizations.Failure;
import com.github.thxmasj.backend.identityprovider.Authorizations.Outcome;
import com.github.thxmasj.backend.identityprovider.Authorizations.Redeeming;
import com.github.thxmasj.backend.identityprovider.Authorizations.SignIn;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import reactor.core.publisher.Mono;

/// The sign-ins with the upstream providers at their callbacks, an entity type of their own, `Upstream sign-in`, with an
/// entity for each return of a user from an upstream provider. The code is redeemed at the provider of the callback,
/// and the user gets the subject that provider gives its users, see [Upstream#subject(String)]. The authorization is
/// looked up first, and a user returning to the callback of another provider than it chose, or to an authorization
/// which no longer waits for the user, is refused without redeeming the code.
///
/// A code can be redeemed only once, so it is redeemed by an at-most-once outbox request, which is sent once the
/// redemption is stored, and whose response the outbox tells the sign-in, in the session of the callback. A transition
/// calculated again, e.g. after a concurrent change, doesn't redeem the code again, as nothing is sent until the
/// redemption is stored. The code and the secret of the sign-in are masked in the event log, as are the token request
/// and its response, so the upstream provider's code and tokens never enter it. The ID token is verified against the
/// nonce of the secret, which is stored, as the secret isn't. Only the user signed in, or the failure, is passed on to
/// the authorization.
public final class UpstreamSignIn {

  static final UUID Id = UUID.fromString("9f2d6b8e-3a1c-4e57-b9d4-6c0a2e8f1b73");

  enum States implements State {Redeeming, Redeemed}

  /// The code of the upstream provider and the secret its PKCE verifier is derived from, which the token request is
  /// created from, and which are not stored
  record Redemption(Upstream upstream, String code, String secret) {}

  /// The upstream providers, by id, with the only one by the empty string
  private final Map<String, Upstream> upstreams;
  private final AtMostOnceDispatcher<Redemption, HttpRequest<String>> tokenRequests;
  private final EntityType entityType;

  /// @param upstreams the upstream providers, whose clients create the token requests and verify the ID tokens, or none
  ///                  for the entity type only, whose transitions are not taken
  /// @param forwarder the HTTP client the token requests are sent with
  public UpstreamSignIn(List<Upstream> upstreams, HttpClient forwarder) {
    this.upstreams = upstreams.stream().collect(toMap(UpstreamSignIn::key, u -> u));
    this.entityType = EntityType.of("Upstream sign-in", Id, this::transitions);
    AtMostOnce<HttpRequest<String>, Void> tokenRequest = HttpOutbox.atMostOnce()
        .requestPayloadType(DataType.string())
        .responsePayloadType(DataType.string())
        .forwarder(forwarder)
        .inflightTimeout(Duration.ofSeconds(10))
        .processType(entityType)
        .onNotSent(UpstreamTokenRequestFailed)
        .onMissingResponse(UpstreamTokenRequestFailed)
        .onInvalidResponseRejection(UpstreamTokenRequestFailed)
        .onInvalidResponseUnknown(UpstreamTokenRequestFailed)
        .contentParser(m -> Validated.valid(m.body() != null ? new String(m.body(), UTF_8) : ""))
        .onSuccess(UpstreamTokenReceived, HttpResponse::body)
        .onFailure(UpstreamTokenRequestFailed)
        // A valid response which is neither accepted nor rejected, e.g. a 204 or a redirect, fails the sign-in too, so
        // that it is answered
        .onValidResponseUnknown(UpstreamTokenRequestFailed)
        .isAccepted(r -> r.statusCode() == 200)
        .isRejected(r -> r.statusCode() >= 400)
        .isRejectedByInvalidResponse(d -> d.t1().statusCode() >= 400)
        // The code and the PKCE verifier of the request, and the tokens of the response. The client secret of the
        // identity provider at the upstream provider is in the Authorization header, which is always masked.
        .masking(Masking.formFields("code", "code_verifier").andResponseBody())
        .build("UpstreamTokenRequest", UUID.fromString("5a9d3f7b-2e1c-4c86-b0f4-6e2a8d4c1f93"));
    this.tokenRequests = AtMostOnceDispatcher.reactive(tokenRequest, (_, r) -> r.upstream().client().tokenRequest(r.code(), r.secret()));
  }

  public EntityType entityType() {
    return entityType;
  }

  private Map<State, List<TransitionModel<?, ?>>> transitions() {
    return Map.of(
        Begin, List.of(
            onEvent(CallbackReceived).to(States.Redeeming)
                .assembleInput()
                // The authorization, which only the provider it chose signs the user in for, whatever cookies reach the
                // callback of another. isRejected() marks a rejected lookup, of an authorization which is unknown or no
                // longer waits for the user, as handled.
                .trigger(AuthorizationLookedUp).on(Authorization).identifiedBy(callback -> entityId(callback.authorization()))
                .when(d -> d.t2().isRejected() || !d.t2().isAccepted()).then(unanswerable(), _ -> null)
                .when(d -> !Objects.equals(d.t1().upstream(), d.t2().accepted().event().getUnmarshalledData().upstream())).then(
                    unanswerable(),
                    d -> {
                      System.err.println("Sign-in refused for authorization " + d.t1().authorization() + ", as the user returned to the callback of another upstream provider than it chose");
                      return null;
                    }
                )
                .when(d -> d.t1().upstreamError() != null || d.t1().upstreamCode() == null).then(
                    passOn(UpstreamSignInFailed, UserAuthenticationFailed, Outcome::failure),
                    d -> new Outcome(d.t1().authorization(), null, upstreamFailure(d.t1().upstreamError()))
                )
                .when(d -> !OpenIdConnectClient.isSecret(d.t1().secret())).then(
                    passOn(UpstreamSignInFailed, UserAuthenticationFailed, Outcome::failure),
                    d -> new Outcome(d.t1().authorization(), null, new Failure("server_error", "The sign-in has expired, or was started in another browser"))
                )
                .otherwise(
                    onEvent(UpstreamCodeRedemptionRequested).to(States.Redeeming)
                        .assemble(c -> tuple(new Redemption(upstream(c.input().upstream()), c.input().upstreamCode(), c.input().secret()), DispatchContext.of(c), c.input()))
                        .trigger(tokenRequests.requestDispatched()).withReactive(d -> tokenRequests.input(d.t2(), d.t1())).on(tokenRequests.outbox()).identifiedBy(newEntityId())
                        .output(d -> d.t1().t3()).masked(Redeeming::stored),
                    d -> redeeming(d.t1())
                )
        ),
        States.Redeeming, List.of(
            onEvent(UpstreamTokenReceived).to(States.Redeemed)
                .assembleReactive(c -> outcome(c.input(), c.log().one(UpstreamCodeRedemptionRequested)))
                .when(o -> o.signIn() != null).then(passOn(UpstreamUserSignedIn, UserAuthenticated, Outcome::signIn), o -> o)
                .when(o -> o.failure() != null).then(passOn(UpstreamSignInFailed, UserAuthenticationFailed, Outcome::failure), o -> o)
                .otherwise(unanswerable(), _ -> null),
            onEvent(UpstreamTokenRequestFailed).to(States.Redeemed)
                .assemble(c -> new Outcome(
                    c.log().one(UpstreamCodeRedemptionRequested).authorization(),
                    null,
                    new Failure("server_error", "The sign-in with the identity provider failed")
                ))
                .otherwise(passOn(UpstreamSignInFailed, UserAuthenticationFailed, Outcome::failure), o -> o)
        ),
        States.Redeemed, List.of()
    );
  }

  private static Redeeming redeeming(Callback callback) {
    return new Redeeming(callback.upstream(), callback.authorization(), OpenIdConnectClient.nonce(callback.secret()), callback.upstreamCode(), callback.secret());
  }

  /// The upstream provider of the id, null for the only one, or null if there is none of it
  private Upstream upstream(String id) {
    return upstreams.get(id != null ? id : "");
  }

  private static String key(Upstream upstream) {
    return upstream.id() != null ? upstream.id() : "";
  }

  /// The failure of a user returning without a code. The error of the upstream provider is passed on only if it is one
  /// of the known ones, which are short.
  private static Failure upstreamFailure(String upstreamError) {
    String error = upstreamError != null && Authorizations.upstreamErrors.contains(upstreamError) ? upstreamError : "server_error";
    return new Failure(error, "The sign-in failed at the identity provider: " + error);
  }

  /// The user of the ID token of the response of the token request, verified by the provider of the redemption against
  /// its nonce, with the code generated for the client, or the failure if the ID token is invalid, or its subject is
  /// too long or one of another provider, see [Upstream#isSubjectTooLong(String)] and
  /// [Upstream#isSubjectOfAnother(String, java.util.Collection)]
  private Mono<Outcome> outcome(String tokenResponse, Redeeming redeeming) {
    UUID authorization = redeeming.authorization();
    Upstream upstream = upstream(redeeming.upstream());
    // A provider removed from the configuration while the code was redeemed
    if (upstream == null)
      return Mono.just(new Outcome(authorization, null, new Failure("server_error", "The identity provider is unknown")));
    return upstream.client().verifyWithNonce(tokenResponse, redeeming.nonce())
        .map(claims -> Authorizations.user(upstream, claims))
        .map(user -> {
          if (user.subject() == null)
            return new Outcome(authorization, null, null);
          if (Upstream.isSubjectTooLong(user.subject())) {
            System.err.println("Sign-in with the upstream provider refused for authorization " + authorization + ", as the subject is longer than " + Upstream.MaxSubjectLength + " characters");
            return new Outcome(authorization, null, new Failure("server_error", "The user's subject at the identity provider is too long"));
          }
          if (upstream.isSubjectOfAnother(user.subject(), upstreams.values())) {
            System.err.println("Sign-in with the upstream provider refused for authorization " + authorization + ", as the subject is one of another provider");
            return new Outcome(authorization, null, new Failure("access_denied", "The user's subject at the identity provider is one another identity provider gives its users"));
          }
          String code = Secrets.generate();
          return new Outcome(authorization, new SignIn(user, Secrets.hash(code), code), null);
        })
        .onErrorResume(e -> {
          System.err.println("Sign-in with the upstream provider failed for authorization " + authorization + ": " + e);
          return Mono.just(new Outcome(authorization, null, new Failure("server_error", "The sign-in with the identity provider failed")));
        });
  }

  /// Passes the outcome on to the authorization, which answers the user. One it can't be passed on to is answered with
  /// an error page.
  private static <T> TransitionModel<Outcome, Void> passOn(EventType<Outcome, Void> type, EventType<T, ?> event, Function<Outcome, T> data) {
    return onEvent(type).to(States.Redeemed)
        .assembleInput()
        .trigger(event).with(data).on(Authorization).identifiedBy(o -> entityId(o.authorization()))
        // isRejected() marks a rejected event as handled
        .when(d -> d.t2().isRejected() || !d.t2().isAccepted()).then(unanswerable(), _ -> null)
        .otherwise(onEvent(SignInPassedOn).to(States.Redeemed).output(), _ -> null);
  }

  private static TransitionModel<Void, Void> unanswerable() {
    return onEvent(SignInUnanswerable).to(States.Redeemed)
        .trigger(Replies.ReplyCreated).with(_ -> new Reply(400, "{}")).on(Request).identifiedBy(entityIdFromSession())
        .output();
  }

}
