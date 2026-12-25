package com.github.thxmasj.backend.identityprovider.api;

import static com.github.thxmasj.backend.core.EntitySelector.entityIdFromSession;
import static com.github.thxmasj.backend.core.TransitionModelBuilder.WithEvent.onEvent;
import static com.github.thxmasj.backend.core.Validated.invalid;
import static com.github.thxmasj.backend.core.Validated.valid;
import static com.github.thxmasj.backend.http.inbox.HttpInboxRequest.newEntity;
import static com.github.thxmasj.backend.http.inbox.HttpInboxRequest.when;
import static com.github.thxmasj.backend.identityprovider.Replies.ReplyCreated;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.TransitionModelBuilder.TransitionContext;
import com.github.thxmasj.backend.core.Validated;
import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpDataType;
import com.github.thxmasj.backend.http.HttpRequest.Method;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.Masking;
import com.github.thxmasj.backend.http.inbox.Form;
import com.github.thxmasj.backend.transport.inbox.Authorizer;
import com.github.thxmasj.backend.transport.inbox.RoutedRequest;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.HttpInboxRequest;
import com.github.thxmasj.backend.http.inbox.ResponseEventType;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.identityprovider.Authorizations;
import com.github.thxmasj.backend.identityprovider.Clients.Registration;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import com.github.thxmasj.backend.identityprovider.Scopes;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.Upstream;
import com.github.thxmasj.backend.identityprovider.UpstreamSignIn;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/// The HTTP requests of the identity provider, every one of which is an inbox request, without a filter in front of
/// the inbox. What they do with credentials, see [Endpoints], keeps the credentials out of the event log: the secrets,
/// codes and tokens are only in the session of a request, and masked in the requests and responses stored. The
/// requests answered at once, e.g. the health check, the public keys and the metadata, and the requests refused before
/// they reach the entities of the identity provider, are not stored.
public interface Inbox {

  /// The header of the registrations of the identity provider itself, e.g. of the bootstrap client, with a key only
  /// the process knows, which the event log masks
  String InternalHeader = "X-Idp-Internal";
  /// The client id of the client registering a client, of a registration of the identity provider itself
  String RegisteredByHeader = "X-Idp-Registered-By";
  /// The hash of the secret of the client registered, of a registration of the identity provider itself
  String SecretHashHeader = "X-Idp-Client-Secret-Hash";

  /// The longest `state` and `nonce` accepted, which are stored in the event log
  int maxParameterLength = 1000;
  Pattern codeChallengePattern = Pattern.compile("[A-Za-z0-9._~-]{43,128}");

  /// A request answered at once with the response
  EventType<HttpResponse<byte[]>, Void> AnswerRequested = EventType.of(
      "Answer requested",
      UUID.fromString("c7e3a9f1-4b2d-4e86-a0c5-8d1f6b3e9a27"),
      HttpDataType.forResponse(),
      DataType.none()
  );
  ResponseEventType<HttpResponse<byte[]>> Answered = new ResponseEventType<>(
      "Answered",
      UUID.fromString("1b8f5d3a-6c9e-4a27-b4d1-e2a7c0f9b356"),
      HttpDataType.forResponse()
  );

  enum AnswerStates implements State {Answered}

  /// The answers of the requests answered at once, which are entities of the session only
  EntityType.NotStored Answers = EntityType.notStored("Answers", UUID.fromString("5d0a8e2c-7f4b-4c19-9e63-b1f8d4a2c705"), () -> Map.of(
      EntityType.Begin, List.of(
          onEvent(AnswerRequested).to(AnswerStates.Answered)
              .assembleInput()
              .trigger(Answered).with(d -> d).on(HttpInbox.Request).identifiedBy(entityIdFromSession())
              .output()
      ),
      AnswerStates.Answered, List.of()
  ));

  /// The requests answered at once, which are not stored: the health check, the public keys and the metadata, the
  /// requests refused before they reach the entities of the identity provider, e.g. without client authentication,
  /// and those of unknown paths or methods
  static HttpInboxRequest<HttpResponse<byte[]>> immediateHttpRequest(Endpoints endpoints) {
    return HttpInboxRequest
        .matching(m -> endpoints.immediate(m) != null)
        .contentParser(m -> valid(endpoints.immediate(m)))
        .notStored()
        .process(AnswerRequested, Answers, RoutedRequest::body, newEntity())
        .response(Answered, TransitionContext::input)
        .build("ImmediateHttpRequest", UUID.fromString("8a4c2e6f-1d9b-4f73-a5e0-3c7b9d1f2e84"));
  }

  /// The masking of a token request: its credentials in the form, the code, the code verifier, a client secret, a
  /// client assertion, the tokens of a token exchange and the refresh token, also in a body which isn't a form and in
  /// the query, where a client may put them by mistake, and the tokens of its response
  private static Masking tokenMasking() {
    String[] credentials = {"code", "code_verifier", "client_secret", "client_assertion", "subject_token", "actor_token", "refresh_token"};
    return Masking.formFields(credentials).andQueryParameters(credentials).andResponseBody();
  }

  /// A request to the token endpoint, `POST /token`, with client authentication by HTTP Basic or by a client assertion
  /// of `private_key_jwt`, or with the `client_id` of a public client, processed on the token requests: one refused at
  /// the endpoint, e.g. with a secret in its form as well as in HTTP Basic, a code redemption of the grant type `authorization_code`, a token exchange of RFC 8693,
  /// a refresh of the grant type `refresh_token`, or a token request of the grant type `client_credentials`. One without client authentication is answered at once,
  /// by the [#immediateHttpRequest(Endpoints)]. Its form and credentials are parsed by its content parser, whose result
  /// chooses the process. The code, the code verifier, the client assertion, the subject token, the refresh token and a
  /// client secret wrongly in the form are masked in the event log, and the response, with the tokens signed.
  static HttpInboxRequest<Endpoints.TokenEndpointRequest> tokenHttpRequest(EntityType tokenRequest, Endpoints endpoints) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.POST && m.uri().getPath().equals("/token"))
        .contentParser(endpoints::tokenEndpointRequest)
        .masking(tokenMasking())
        .process(when("refused", r -> r.refusal() != null), Tokens.TokenRefused, tokenRequest, r -> r.body().refusal(), newEntity())
        .process(when("grant_type == authorization_code", r -> r.codeRedemption() != null), Tokens.CodeRedemptionRequested, tokenRequest, r -> r.body().codeRedemption(), newEntity())
        .process(when("grant_type == token-exchange", r -> r.tokenExchange() != null), Tokens.TokenExchangeRequested, tokenRequest, r -> r.body().tokenExchange(), newEntity())
        .process(when("grant_type == refresh_token", r -> r.refresh() != null), Tokens.RefreshRequested, tokenRequest, r -> r.body().refresh(), newEntity())
        .process(Tokens.TokenRequested, tokenRequest, r -> r.body().clientCredentials(), newEntity())
        .response(ReplyCreated, endpoints::tokenEndpointResponse)
        .build("TokenHttpRequest", UUID.fromString("d1c8f5a2-3e97-4b06-a4d1-5f2b8e7c9a63"));
  }

  /// A registration of the identity provider itself, e.g. of the bootstrap client, with the hash of a secret of its
  /// own, see [Endpoints#internalRegistration(String, String, byte\[\])]
  HttpInboxRequest<Clients.RegistrationRequest> InternalRegistrationHttpRequest = HttpInboxRequest
      .matching(m -> m.method() == Method.POST && m.uri().getPath().equals("/clients") && Endpoints.isInternal(m))
      .contentParser(m -> {
        Validated<Registration> registration = registration(m, m.headerValue(RegisteredByHeader), m.headerValue(SecretHashHeader));
        return registration.isInvalid() ? invalid(registration.invalidReason()) : valid(new Clients.RegistrationRequest(registration.validValue(), null));
      })
      .masking(Masking.requestHeaders(InternalHeader))
      .process(Clients.RegistrationRequested, Clients.ClientRegistration, r -> r.body(), newEntity())
      .response(ReplyCreated, Inbox::reply)
      .build("InternalRegistrationHttpRequest", UUID.fromString("2e6c0a4f-8b3d-4f91-a7e5-d9c1b5f3a068"));

  /// A client registration request, `POST /clients`, of a client with the registration scope, by a bearer token or one
  /// bound by DPoP with its proof. The response, with the secret generated for the client, is masked in the event log.
  static HttpInboxRequest<Clients.RegistrationRequest> registrationHttpRequest(Endpoints endpoints) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.POST && m.uri().getPath().equals("/clients"))
        .contentParser(endpoints::registration)
        .authorizer(Authorizer.once(endpoints::registrationAuthorization))
        .masking(Masking.responseBody())
        .process(Clients.RegistrationRequested, Clients.ClientRegistration, r -> r.body().registeredBy(r.authorizedSubject()), newEntity())
        .response(ReplyCreated, Endpoints::registered)
        .build("RegistrationHttpRequest", UUID.fromString("f7a2c6e9-4d15-4b83-9e0a-1c5d8b3f6e24"));
  }

  /// An authorization request of a user, `GET /authorize`, which redirects the user to the upstream provider chosen
  /// with the secret of the sign-in in a cookie, which the event log masks. One which hasn't chosen one of several
  /// providers is answered at once with a page to choose one on, see [Endpoints#immediate(HttpRequest)]. One of a
  /// client of a Client ID Metadata Document starts at a [MetadataDocuments] fetch, which passes its client on to the
  /// authorization, or shows the user the consent page first, if its host isn't trusted.
  static HttpInboxRequest<Authorizations.Request> authorizationHttpRequest(Endpoints endpoints, EntityType metadataDocuments) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.GET && m.uri().getPath().equals("/authorize"))
        .contentParser(m -> authorizationRequest(m, endpoints.upstreams(), endpoints.metadataDocuments()))
        // The consent page has the token which its answer must have
        .masking(Masking.responseBody())
        .process(when("client_id is a URL", r -> r.trust() != null), MetadataDocuments.MetadataDocumentRequested, metadataDocuments, r -> r.body(), newEntity())
        .process(Authorizations.AuthorizationRequested, Authorizations.Authorization, r -> r.body(), newEntity())
        .response(ReplyCreated, endpoints::authorizationResponse)
        .build("AuthorizationHttpRequest", UUID.fromString("709a9c55-28ab-4aaf-83b6-b5755fc4c50b"));
  }

  /// The answer of the user on the consent page, `POST /authorize/consent`, to the authorization waiting for it, which
  /// redirects the user to the upstream provider if the user allowed the client, or to the client with
  /// `access_denied`. One without the cookie of the page, which binds the answer to the browser the page was shown in,
  /// is answered at once with an error page, see [Endpoints#immediate(HttpRequest)].
  static HttpInboxRequest<Endpoints.ConsentAnswer> consentHttpRequest(Endpoints endpoints) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.POST && m.uri().getPath().equals(Endpoints.consentPath))
        .contentParser(endpoints::consentAnswer)
        .masking(Masking.formFields("token"))
        .process(when("allowed", Endpoints.ConsentAnswer::allowed), Authorizations.ConsentGiven, Authorizations.Authorization, r -> r.body().tokenHash(), (_, answer) -> HttpInboxRequest.entityId(answer.authorization()))
        .process(Authorizations.ConsentDenied, Authorizations.Authorization, r -> r.body().tokenHash(), (_, answer) -> HttpInboxRequest.entityId(answer.authorization()))
        // As the response to the authorization request would have been: the consent cookie is left to expire, rather than
        // cleared, so that an answer sent again after the first was answered, e.g. by a user who clicked twice, is still
        // the browser's, and answered as the first was
        .response(ReplyCreated, endpoints::authorizationResponse)
        .build("ConsentHttpRequest", UUID.fromString("b4e8d2a6-9c13-4f57-a1e0-6d3f8b5c2a94"));
  }

  /// The user returning from an upstream provider to its callback, `GET /callback/<id>`, or `GET /callback` from the
  /// only one, whose code is redeemed by an [UpstreamSignIn]. The code of the upstream provider, the cookie and the
  /// redirect to the client with the code generated for it are masked in the event log.
  static HttpInboxRequest<Authorizations.Callback> callbackHttpRequest(Endpoints endpoints, EntityType upstreamSignIn) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.GET && endpoints.callbackUpstream(m.uri().getPath()).isPresent())
        .contentParser(endpoints::callback)
        .masking(Masking.queryParameters("code").andResponseHeaders("Location"))
        .process(Authorizations.CallbackReceived, upstreamSignIn, r -> r.body(), newEntity())
        .response(ReplyCreated, endpoints::callbackResponse)
        .build("CallbackHttpRequest", UUID.fromString("0c0f5f0e-4a5d-4b8e-9d6b-2a7c3e1f8d42"));
  }

  /// A UserInfo request, `GET /userinfo`, with a valid access token, a bearer token or one bound by DPoP with its
  /// proof, processed on the token request which issued the token
  static HttpInboxRequest<String> userInfoHttpRequest(EntityType tokenRequest, Endpoints endpoints) {
    return HttpInboxRequest
        .matching(m -> m.method() == Method.GET && m.uri().getPath().equals("/userinfo"))
        .contentParser(Endpoints::tokenId)
        .authorizer(Authorizer.once(endpoints::userInfoAuthorization))
        .process(Tokens.UserInfoRequested, tokenRequest, (_, tokenId) -> HttpInboxRequest.entityId(tokenId))
        .response(ReplyCreated, endpoints::userInfoResponse)
        .build("UserInfoHttpRequest", UUID.fromString("1d6e8f3a-9b2c-4c7d-a5e0-3f8b6d1c9e24"));
  }

  static HttpResponse<byte[]> reply(TransitionContext<Reply> c) {
    return new HttpResponse<>(
        c.input().status(),
        reasonPhrase(c.input().status()),
        Headers.of(
            "Content-Type", "application/json;charset=UTF-8",
            // Responses with credentials must not be cached, RFC 6749 section 5.1
            "Cache-Control", "no-store",
            "X-Correlation-Id", c.correlationId()
        ),
        c.input().body().getBytes(UTF_8)
    );
  }

  /// The inbox of the identity provider for its entity types only, e.g. for a backoffice or a diagram. Its requests
  /// can't be served, as it has no keys.
  static HttpInbox inbox(Duration tokenLifetime) {
    return inbox(new Tokens.Lifetimes(tokenLifetime, Config.DefaultRefreshTokenLifetime, null), new Endpoints(null, List.of(), Map.of(), MetadataDocumentPolicy.Disabled), new JdkHttpClient(), new MetadataDocumentClient(), true);
  }

  /// The inbox of the identity provider, whose requests trigger events on the clients, the token requests, whose tokens
  /// live as long as the lifetimes say, and the authorizations
  ///
  /// @param keys                 the keys tokens are signed and verified with
  /// @param upstreams            the providers users sign in with, none if users can't sign in
  /// @param importedSecretHashes the BCrypt hashes of the secrets of the imported clients, by client id
  /// @param forwarder            the HTTP client the token requests to the upstream providers are sent with
  static HttpInbox inbox(Tokens.Lifetimes lifetimes, Keys keys, List<Upstream> upstreams, Map<String, String> importedSecretHashes, HttpClient forwarder) {
    return inbox(lifetimes, keys, upstreams, importedSecretHashes, forwarder, MetadataDocumentPolicy.Disabled, new MetadataDocumentClient());
  }

  /// The inbox of the identity provider, as [#inbox(Tokens.Lifetimes, Keys, List, Map, HttpClient)], with the clients
  /// of Client ID Metadata Documents the policy accepts
  ///
  /// @param documents the HTTP client the documents are fetched with, see [MetadataDocumentClient]
  static HttpInbox inbox(Tokens.Lifetimes lifetimes, Keys keys, List<Upstream> upstreams, Map<String, String> importedSecretHashes, HttpClient forwarder, MetadataDocumentPolicy metadataDocuments, HttpClient documents) {
    return inbox(lifetimes, new Endpoints(keys, upstreams, importedSecretHashes, metadataDocuments), forwarder, documents, !upstreams.isEmpty());
  }

  private static HttpInbox inbox(Tokens.Lifetimes lifetimes, Endpoints endpoints, HttpClient forwarder, HttpClient documents, boolean signIn) {
    EntityType tokenRequest = Tokens.tokenRequest(lifetimes);
    // In the order they are matched in, as the first matching one takes a request
    var requests = new ArrayList<HttpInboxRequest<?>>(List.of(
        immediateHttpRequest(endpoints),
        tokenHttpRequest(tokenRequest, endpoints),
        InternalRegistrationHttpRequest,
        registrationHttpRequest(endpoints)
    ));
    if (signIn)
      requests.addAll(List.of(
          authorizationHttpRequest(endpoints, new MetadataDocuments(documents).entityType()),
          consentHttpRequest(endpoints),
          callbackHttpRequest(endpoints, new UpstreamSignIn(endpoints.upstreams(), forwarder).entityType()),
          userInfoHttpRequest(tokenRequest, endpoints)
      ));
    return HttpInbox.of(requests);
  }

  /// An authorization request of RFC 6749 section 4.1.1 and OpenID Connect Core section 3.1.2.1. A request without a
  /// valid client id and redirect URI is invalid, as the client can't be told by a redirect. Other problems are
  /// told the client by a redirect with the error, once the client and the redirect URI are found valid.
  ///
  /// The upstream provider is the one `idp_hint` names, or the only one. A request naming none of the providers is told
  /// the client as `invalid_request`, except with the only provider of `UPSTREAM_ISSUER`, which has no id and ignores
  /// `idp_hint`, as before there could be several. One naming none of several has no upstream provider, and is answered at once with
  /// a page to choose one on.
  ///
  /// The client id is that of a registered client, or the URL of a Client ID Metadata Document of a client the policy
  /// may accept, with the trust of its host, which the [MetadataDocuments] fetch refuses if it is not allowed.
  static Validated<Authorizations.Request> authorizationRequest(HttpRequest<byte[]> request, List<Upstream> upstreams, MetadataDocumentPolicy metadataDocuments) {
    Map<String, String> query;
    try {
      query = Form.parse(request.uri().getRawQuery());
    } catch (IllegalArgumentException e) {
      return invalid(e.getMessage());
    }
    String clientId = query.get("client_id");
    boolean document = metadataDocuments.accepts(clientId);
    if (!Clients.isValidClientId(clientId) && !document)
      return invalid("client_id is missing or invalid");
    String redirectUri = query.get("redirect_uri");
    if (redirectUri == null || redirectUri.length() > Clients.maxRedirectUriLength)
      return invalid("redirect_uri is missing or too long");
    String state = query.get("state");
    if (state != null && state.length() > maxParameterLength)
      state = null;
    String scope = query.get("scope");
    String nonce = query.get("nonce");
    String challenge = query.get("code_challenge");
    String method = query.get("code_challenge_method");
    String responseType = query.get("response_type");
    String prompt = query.get("prompt");
    // One resource at most, RFC 8707 section 2, as a token has one audience. A query with several is invalid, as a
    // repeated parameter.
    String resource = query.get("resource");
    // The only provider of UPSTREAM_ISSUER has no id, and there is nothing to choose, so idp_hint is ignored, as it was
    // before there could be several providers
    boolean ofIds = !(upstreams.size() == 1 && upstreams.getFirst().id() == null);
    String hint = ofIds ? query.get("idp_hint") : null;
    String upstream = hint == null && upstreams.size() == 1 ? upstreams.getFirst().id() : null;
    boolean knownHint = hint != null && upstreams.stream().anyMatch(u -> hint.equals(u.id()));
    if (knownHint)
      upstream = hint;
    String[] error = null;
    if (query.get("state") != null && state == null)
      error = new String[] {"invalid_request", "state is too long"};
    else if (responseType == null)
      error = new String[] {"invalid_request", "response_type is missing"};
    else if (!responseType.equals("code"))
      error = new String[] {"unsupported_response_type", "Only the response type code is supported"};
    else if (query.containsKey("response_mode") && !query.get("response_mode").equals("query"))
      error = new String[] {"invalid_request", "Only the response mode query is supported"};
    else if (query.containsKey("request"))
      error = new String[] {"request_not_supported", "Request objects are not supported"};
    else if (query.containsKey("request_uri"))
      error = new String[] {"request_uri_not_supported", "Request objects are not supported"};
    else if (scope == null || !Scopes.isValid(scope) || !Scopes.parse(scope).contains("openid"))
      error = new String[] {"invalid_scope", "scope must include openid"};
    else if (nonce != null && nonce.length() > maxParameterLength)
      error = new String[] {"invalid_request", "nonce is too long"};
    else if (challenge == null && method != null)
      error = new String[] {"invalid_request", "code_challenge is missing"};
    else if (challenge != null && !"S256".equals(method))
      error = new String[] {"invalid_request", "code_challenge_method must be S256"};
    else if (challenge != null && !codeChallengePattern.matcher(challenge).matches())
      error = new String[] {"invalid_request", "code_challenge is invalid"};
    else if (hint != null && !knownHint)
      error = new String[] {"invalid_request", "idp_hint is not one of the identity providers"};
    // audience is for the token exchange only, so an app that names its service with it, as some SDKs do, is told so,
    // rather than given a token for another audience without knowing
    else if (query.containsKey("audience"))
      error = new String[] {"invalid_request", "audience is not supported: name the resource with resource"};
    else if (resource != null && !Clients.isValidResource(resource))
      error = new String[] {"invalid_target", "resource must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters"};
    // Without a session the user can't be signed in without interaction
    else if (prompt != null && List.of(prompt.split(" ")).contains("none"))
      error = new String[] {"login_required", "The user must sign in"};
    return valid(new Authorizations.Request(
        clientId,
        redirectUri,
        error == null ? scope : null,
        state,
        error == null ? nonce : null,
        error == null ? challenge : null,
        error != null ? error[0] : null,
        error != null ? error[1] : null,
        error == null ? upstream : null,
        error == null ? Clients.normalized(resource) : null,
        document ? metadataDocuments.trust(clientId) : null
    ));
  }

  /// A registration request, e.g. `{"client_id": "orders", "scope": "orders:read orders:write"}`, with an optional
  /// `subject` for the `sub` of the client's tokens. A client without `scope` has no scopes. A client of
  /// `private_key_jwt` registers its public keys, `jwks`, and gets no secret. A client with `dpop_bound_access_tokens`
  /// `true`, RFC 9449 section 5.2, gets only access tokens bound by DPoP. A public client, of `none`, gets no secret, and
  /// has the grant type `authorization_code`, and `refresh_token` if it likes, without scopes or claims. A client which is a service may have a
  /// `resource`, the `aud` of the tokens for it, and a client of the token exchange grant has the
  /// `token_exchange_targets` it may exchange tokens for. A client may have a `default_resource`, the resource of a
  /// client, which its tokens are for when it names none.
  ///
  /// @param registeredBy the client id of the client registering the client
  /// @param secretHash   the hash of the secret of the client
  static Validated<Registration> registration(HttpRequest<byte[]> request, String registeredBy, String secretHash) {
    if (registeredBy == null)
      return invalid("Unauthenticated");
    Validated<Registration> registration = registration(request, secretHash);
    return registration.isInvalid() ? registration : valid(registration.validValue().registeredBy(registeredBy));
  }

  /// A registration of the request's body, with the hash of the secret generated for the client unless it
  /// authenticates with `private_key_jwt` or is public, on behalf of no client yet
  static Validated<Registration> registration(HttpRequest<byte[]> request, String secretHash) {
    if (secretHash == null)
      return invalid("Unauthenticated");
    JsonNode body;
    try {
      body = request.body() != null ? DataType.objectMapper.readTree(request.body()) : null;
    } catch (JacksonException e) {
      return invalid("Body is not JSON");
    }
    if (body == null || !body.isObject())
      return invalid("Body is not a JSON object");
    JsonNode clientId = body.get("client_id");
    if (clientId == null || !clientId.isString() || !Clients.isValidClientId(clientId.asString()))
      return invalid("client_id must be 1 to 100 of the characters A-Z, a-z, 0-9, '.', '_', '~' and '-'");
    // A client without scopes, which is imported, has no scope
    JsonNode scope = optional(body, "scope");
    if (scope != null && (!scope.isString() || !Scopes.isValid(scope.asString())))
      return invalid("scope must be a space separated list of scopes");
    JsonNode subject = optional(body, "subject");
    if (subject != null && (!subject.isString() || !Clients.isValidSubject(subject.asString())))
      return invalid("subject must be a string of 1 to " + Clients.maxSubjectLength + " characters, not blank and without control characters");
    JsonNode resource = optional(body, "resource");
    if (resource != null && (!resource.isString() || !Clients.isValidResource(resource.asString())))
      return invalid("resource must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    JsonNode defaultResource = optional(body, "default_resource");
    if (defaultResource != null && (!defaultResource.isString() || !Clients.isValidResource(defaultResource.asString())))
      return invalid("default_resource must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    List<String> grantTypes = strings(optional(body, "grant_types"));
    List<String> redirectUris = strings(optional(body, "redirect_uris"));
    List<String> targets = strings(optional(body, "token_exchange_targets"));
    if (optional(body, "grant_types") != null && grantTypes == null)
      return invalid("grant_types must be an array of strings");
    if (optional(body, "redirect_uris") != null && redirectUris == null)
      return invalid("redirect_uris must be an array of strings");
    if (optional(body, "token_exchange_targets") != null && targets == null)
      return invalid("token_exchange_targets must be an array of strings");
    grantTypes = grantTypes != null ? grantTypes.stream().distinct().toList() : List.of(Clients.ClientCredentials);
    redirectUris = redirectUris != null ? redirectUris.stream().distinct().toList() : List.of();
    String invalidGrant = Clients.invalidGrant(grantTypes, redirectUris, targets != null ? targets : List.of());
    targets = targets != null ? targets.stream().map(Clients::normalized).distinct().toList() : List.of();
    if (invalidGrant != null)
      return invalid(invalidGrant);
    JsonNode method = optional(body, "token_endpoint_auth_method");
    if (method != null && (!method.isString() || !Clients.tokenEndpointAuthMethods.contains(method.asString())))
      return invalid("token_endpoint_auth_method must be one of " + String.join(", ", Clients.tokenEndpointAuthMethods));
    boolean privateKeyJwt = method != null && method.asString().equals(Clients.PrivateKeyJwt);
    boolean publicClient = method != null && method.asString().equals(Clients.None);
    // The identity provider doesn't fetch the keys of clients, so that it makes no requests to URLs clients choose
    if (optional(body, "jwks_uri") != null)
      return invalid("jwks_uri is not supported: register the public keys with jwks");
    JsonNode jwks = optional(body, "jwks");
    String publicKeys = null;
    if (privateKeyJwt) {
      if (jwks == null || !jwks.isObject() || (publicKeys = Clients.publicKeys(jwks.toString())) == null)
        return invalid("jwks must be a JWK set of at most 10 public RSA keys of 2048 to 4096 bits or EC keys of the curve P-256, with unique key ids, for private_key_jwt");
    } else if (jwks != null) {
      return invalid("jwks are only for the token_endpoint_auth_method private_key_jwt");
    }
    // A client of private_key_jwt has no secret, and one with a secret no keys
    if (optional(body, "client_secret") != null)
      return invalid("client_secret can't be registered: a secret is generated for a client of client_secret_basic");
    JsonNode dpopBound = optional(body, "dpop_bound_access_tokens");
    if (dpopBound != null && !dpopBound.isBoolean())
      return invalid("dpop_bound_access_tokens must be a boolean");
    JsonNode claims = optional(body, "claims");
    Map<String, Object> claimValues = Map.of();
    if (claims != null) {
      if (!claims.isObject())
        return invalid("claims must be a JSON object");
      var values = new LinkedHashMap<String, Object>();
      for (Map.Entry<String, JsonNode> claim : claims.properties())
        values.put(claim.getKey(), DataType.objectMapper.treeToValue(claim.getValue(), Object.class));
      claimValues = values;
      String invalidClaims = Clients.invalidClaims(claimValues, claims.toString().getBytes(UTF_8).length);
      if (invalidClaims != null)
        return invalid(invalidClaims);
    }
    List<String> scopes = scope != null ? Scopes.parse(scope.asString()) : List.of();
    if (publicClient) {
      String invalidPublicClient = Clients.invalidPublicClient(grantTypes, scopes, claimValues);
      if (invalidPublicClient != null)
        return invalid(invalidPublicClient);
    }
    String authMethod = privateKeyJwt ? Clients.PrivateKeyJwt : publicClient ? Clients.None : Clients.ClientSecretBasic;
    return valid(new Registration(
        clientId.asString(),
        subject != null ? subject.asString() : null,
        privateKeyJwt || publicClient ? null : secretHash,
        scopes,
        null,
        grantTypes,
        redirectUris,
        authMethod,
        publicKeys,
        claimValues,
        dpopBound != null && dpopBound.asBoolean(),
        resource != null ? Clients.normalized(resource.asString()) : null,
        targets,
        defaultResource != null ? Clients.normalized(defaultResource.asString()) : null,
        null,
        null
    ));
  }

  /// The member of a registration, or null if it is absent or null, as many clients of dynamic client registration send
  /// every member of the metadata they know, with null for those they have no value for
  private static JsonNode optional(JsonNode body, String name) {
    JsonNode member = body.get(name);
    return member == null || member.isNull() ? null : member;
  }

  /// The strings of a JSON array, or null if the node is absent or not an array of strings
  private static List<String> strings(JsonNode node) {
    if (node == null || !node.isArray())
      return null;
    var strings = new ArrayList<String>();
    for (JsonNode element : node) {
      if (!element.isString())
        return null;
      strings.add(element.asString());
    }
    return strings;
  }

  private static String reasonPhrase(int status) {
    return switch (status) {
      case 200 -> "OK";
      case 201 -> "Created";
      case 302 -> "Found";
      case 400 -> "Bad Request";
      case 401 -> "Unauthorized";
      case 409 -> "Conflict";
      default -> "Status " + status;
    };
  }

}
