package com.github.thxmasj.backend.identityprovider;

import static com.github.thxmasj.backend.core.EntityType.Begin;
import static com.github.thxmasj.backend.core.EntitySelector.entityIdFromSession;
import static com.github.thxmasj.backend.core.EntitySelector.idEvent;
import static com.github.thxmasj.backend.core.EntitySelector.newEntityId;
import static com.github.thxmasj.backend.core.TransitionModelBuilder.WithEvent.onEvent;
import static com.github.thxmasj.backend.core.Tuples.tuple;
import static com.github.thxmasj.backend.http.inbox.HttpInbox.Request;
import static com.github.thxmasj.backend.identityprovider.Authorizations.Authorization;
import static com.github.thxmasj.backend.identityprovider.Authorizations.AuthorizationOfDocumentClientRequested;
import static com.github.thxmasj.backend.identityprovider.Clients.Client;
import static com.github.thxmasj.backend.identityprovider.Clients.ClientDocumentCached;
import static com.github.thxmasj.backend.identityprovider.Clients.ClientIdClaimed;
import static com.github.thxmasj.backend.identityprovider.Clients.ClientIds;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.EntityId;
import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.core.EventType;
import com.github.thxmasj.backend.core.Severity;
import com.github.thxmasj.backend.core.State;
import com.github.thxmasj.backend.core.StateMachine.ProcessResult;
import com.github.thxmasj.backend.core.TransitionModel;
import com.github.thxmasj.backend.core.Tuples.Tuple2;
import com.github.thxmasj.backend.core.Validated;
import com.github.thxmasj.backend.http.Headers;
import com.github.thxmasj.backend.http.HttpRequest;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.outbox.HttpClient;
import com.github.thxmasj.backend.http.outbox.HttpOutbox;
import com.github.thxmasj.backend.identityprovider.Authorizations.DocumentClient;
import com.github.thxmasj.backend.identityprovider.Clients.Registration;
import com.github.thxmasj.backend.identityprovider.Replies.Reply;
import com.github.thxmasj.backend.transport.outbox.AtMostOnce;
import com.github.thxmasj.backend.transport.outbox.AtMostOnceDispatcher;
import com.github.thxmasj.backend.transport.outbox.DispatchContext;
import java.net.URI;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import reactor.core.publisher.Mono;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/// The clients identified by Client ID Metadata Documents, draft-ietf-oauth-client-id-metadata-document, such as MCP
/// clients: a client whose client id is an `https` URL, see [Clients#isMetadataDocumentClientId(String)], which
/// publishes its metadata at that URL, with the names of RFC 7591. Nothing is registered ahead of time.
///
/// Each authorization request of such a client is a `Metadata document fetch` of its own, which the request starts
/// at, before its `Authorization`. It refuses a client id whose host may not identify clients, and otherwise uses the
/// document as it was last fetched while that copy is valid, or fetches it again by an at-most-once outbox request,
/// in the session of the request. A valid document is the registration of its client: the client is created with the
/// first, and its client id claimed, as for a registered client, so that the token endpoint finds it, and is as each
/// later one says. The registration is then passed on to a new `Authorization`, which checks the request as it checks
/// that of a registered client, and asks the user to allow the client if its host isn't trusted. A document which is
/// invalid, or can't be fetched, is refused on an error page, as the client can't be redirected to, and isn't cached,
/// section 5.2.
///
/// A document is public, so its client is a public client, of `none`, or one of `private_key_jwt` with its public
/// keys in the document, `jwks`. It may only sign users in, by the authorization code grant, and refresh their tokens.
public final class MetadataDocuments {

  static final UUID Id = UUID.fromString("3e9a5c1f-8b27-4d64-a0f3-6c2e9b7d1a58");

  /// The largest document read, section 8.7, which the HTTP client fetching the documents refuses to read past
  public static final int MaxDocumentBytes = 5 * 1024;
  /// How long a document is cached whose response has no caching headers
  static final Duration DefaultCacheLifetime = Duration.ofMinutes(5);
  /// The longest a document is cached, whatever its caching headers say, so that a client changed or withdrawn is seen
  /// within an hour
  static final Duration MaxCacheLifetime = Duration.ofHours(1);
  /// The longest `client_name` accepted, which the consent page shows
  static final int MaxClientNameLength = 200;

  enum States implements State {Fetching, Done}

  /// The response of the server of the document, with its caching headers
  ///
  /// @param cacheControl the `Cache-Control` headers, joined, or null
  /// @param expires      the `Expires` header, or null
  /// @param date         the `Date` header, or null
  /// @param age          the `Age` header, or null
  public record Received(String body, String cacheControl, String expires, String date, String age) {}

  /// A document refused, or one which couldn't be fetched, or a client id whose host may not identify clients
  public record Refusal(String clientId, String reason) {}

  /// A valid document of the client of the request, which is its registration
  public record Fetched(Authorizations.Request request, Registration registration) {}

  /// A document received, with the registration it is, or why it is invalid
  private record Validation(Authorizations.Request request, Registration registration, String invalid) {}

  /// An authorization request of a client of a metadata document. Never stored, as it chooses the transition of the
  /// outcome.
  public static final EventType<Authorizations.Request, Void> MetadataDocumentRequested = EventType.of(
      "Metadata document requested",
      UUID.fromString("a1f7c3e9-5d28-4b64-9e0a-3c8d6b2f1e75"),
      DataType.json(Authorizations.Request.class),
      DataType.none()
  );
  /// A client id whose host may not identify clients, whose document isn't fetched
  public static final EventType<Refusal, Refusal> MetadataDocumentNotAllowed = EventType.of(
      "Metadata document not allowed",
      UUID.fromString("6b2e9d4a-1f73-4c58-a8e0-5d7c3b1f9a26"),
      DataType.json(Refusal.class)
  );
  /// The document as it was last fetched, which is still valid, passed on to the authorization
  public static final EventType<DocumentClient, DocumentClient> CachedMetadataDocumentUsed = EventType.of(
      "Cached metadata document used",
      UUID.fromString("d4a8f2c6-3e91-4b07-b5d3-8a1e6c9f2b40"),
      DataType.json(DocumentClient.class)
  );
  /// The document dispatched to be fetched by an at-most-once outbox request
  public static final EventType<Authorizations.Request, Authorizations.Request> MetadataDocumentFetchRequested = EventType.of(
      "Metadata document fetch requested",
      UUID.fromString("8c3f1a7e-6d42-4e95-a2b8-0f5d9c3e7a14"),
      DataType.json(Authorizations.Request.class)
  );
  /// The response of the server of the document, as the outbox tells it. Never stored, as one of its outcomes always is.
  public static final EventType<Received, Void> MetadataDocumentReceived = EventType.of(
      "Metadata document received",
      UUID.fromString("2f6d8b1c-9a35-4e72-b0c4-7e1a5d3f8b96"),
      DataType.json(Received.class),
      DataType.none()
  );
  /// A valid document, whose client is looked up to be created or changed. Never stored, as it chooses the transition of
  /// the outcome.
  public static final EventType<Fetched, Void> MetadataDocumentValidated = EventType.of(
      "Metadata document validated",
      UUID.fromString("7e1b4d9f-2c68-4a35-8f0e-6b3d9a2c5e17"),
      DataType.unknown(),
      DataType.none()
  );
  /// The first valid document of a client, which creates the client
  public static final EventType<Fetched, Fetched> MetadataDocumentFetched = EventType.of(
      "Metadata document fetched",
      UUID.fromString("c9e5a3b7-4f16-4d82-9a0c-1e7b5d3f8a62"),
      DataType.json(Fetched.class)
  );
  /// A valid document of a client which had one before, which the client is changed to
  public static final EventType<Fetched, Fetched> MetadataDocumentFetchedAgain = EventType.of(
      "Metadata document fetched again",
      UUID.fromString("4a7d2f9c-8e13-4b56-b1f0-9c5e3a7d2b84"),
      DataType.json(Fetched.class)
  );
  /// A document which is invalid
  public static final EventType<Refusal, Refusal> MetadataDocumentRefused = EventType.of(
      "Metadata document refused",
      UUID.fromString("e3b9f5a1-7c24-4d68-8e0b-2a6f4c9d1e53"),
      DataType.json(Refusal.class)
  );
  /// A document which couldn't be fetched: the server couldn't be reached, its address isn't public, it didn't answer
  /// in time, it answered with another status than 200, e.g. a redirect, which isn't followed, or the document is too
  /// large
  public static final EventType<String, Refusal> MetadataDocumentUnavailable = EventType.of(
      "Metadata document unavailable",
      UUID.fromString("1d8c6e2a-5b39-4f74-a6e1-8b4d2f7c3a95"),
      DataType.string(),
      DataType.json(Refusal.class)
  );

  private final AtMostOnceDispatcher<Authorizations.Request, HttpRequest<Void>> fetches;
  private final EntityType entityType;

  /// @param documents the HTTP client the documents are fetched with, which refuses addresses which aren't public, so
  ///                  that a client id can't make the identity provider call its own network, follows no redirects,
  ///                  and reads at most [#MaxDocumentBytes]
  public MetadataDocuments(HttpClient documents) {
    this.entityType = EntityType.of("Metadata document fetch", Id, this::transitions);
    AtMostOnce<HttpRequest<Void>, Void> fetch = HttpOutbox.atMostOnce()
        // A GET has no body
        .requestPayloadType(DataType.none())
        .responsePayloadType(DataType.string())
        .forwarder(documents)
        .inflightTimeout(Duration.ofSeconds(10))
        .processType(entityType)
        .onNotSent(MetadataDocumentUnavailable, _ -> "The metadata document could not be fetched")
        .onMissingResponse(MetadataDocumentUnavailable, _ -> "The server of the metadata document did not answer")
        .onInvalidResponseRejection(MetadataDocumentUnavailable, d -> "The server of the metadata document answered " + d.t1().statusCode() + ", invalidly: " + d.t2())
        .onInvalidResponseUnknown(MetadataDocumentUnavailable, d -> "The server of the metadata document answered " + d.t1().statusCode() + ", invalidly: " + d.t2())
        .contentParser(m -> Validated.valid(m.body() != null ? new String(m.body(), UTF_8) : ""))
        .onSuccess(MetadataDocumentReceived, MetadataDocuments::received)
        .onFailure(MetadataDocumentUnavailable, r -> "The server of the metadata document answered " + r.statusCode())
        // A redirect, which isn't followed, section 4, or another status which is neither accepted nor rejected
        .onValidResponseUnknown(MetadataDocumentUnavailable, r -> "The server of the metadata document answered " + r.statusCode())
        .isAccepted(r -> r.statusCode() == 200)
        .isRejected(r -> r.statusCode() >= 400)
        .isRejectedByInvalidResponse(d -> d.t1().statusCode() >= 400)
        .build("MetadataDocumentRequest", UUID.fromString("5f2a8d6c-1e47-4b93-9c0d-7a3e6b1f4d28"));
    this.fetches = AtMostOnceDispatcher.reactive(fetch, (_, request) -> Mono.just(new HttpRequest<>(
        HttpRequest.Method.GET,
        URI.create(request.clientId()),
        Headers.of("Accept", "application/json"),
        (Void) null
    )));
  }

  public EntityType entityType() {
    return entityType;
  }

  private Map<State, List<TransitionModel<?, ?>>> transitions() {
    return Map.of(
        Begin, List.of(
            onEvent(MetadataDocumentRequested).to(States.Fetching)
                .assemble(c -> tuple(c.input(), c.timestamp().toEpochSecond()))
                .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.t1().clientId()))
                .map(d -> tuple(d.t1(), found(d.t2())))
                .when(d -> Authorizations.NotAllowed.equals(d.t1().t1().trust())).then(
                    notAllowed(),
                    d -> new Refusal(d.t1().t1().clientId(), "The host of the client id may not identify clients by Client ID Metadata Documents")
                )
                .when(d -> d.t2() != null && isFresh(d.t2(), d.t1().t2())).then(cachedUsed(), d -> new DocumentClient(d.t1().t1(), d.t2()))
                .otherwise(fetchRequested(), d -> d.t1().t1())
        ),
        States.Fetching, List.of(
            onEvent(MetadataDocumentReceived).to(States.Done)
                .assemble(c -> validation(c.log().one(MetadataDocumentFetchRequested), c.input(), c.timestamp().toEpochSecond()))
                .when(d -> d.invalid() != null).then(refused(), d -> new Refusal(d.request().clientId(), d.invalid()))
                .otherwise(validated(), d -> new Fetched(d.request(), d.registration())),
            onEvent(MetadataDocumentUnavailable).to(States.Done).severity(Severity.Warning)
                .assemble(c -> new Refusal(c.log().one(MetadataDocumentFetchRequested).clientId(), c.input()))
                .trigger(Replies.ReplyCreated).with(_ -> Reply.error(400, "invalid_client", "The metadata document of the client can't be fetched")).on(Request).identifiedBy(entityIdFromSession())
                .output(Tuple2::t1)
        ),
        States.Done, List.of()
    );
  }

  private static TransitionModel<Refusal, Refusal> notAllowed() {
    return onEvent(MetadataDocumentNotAllowed).to(States.Done).severity(Severity.Warning)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(400, "invalid_client", d.reason())).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  private static TransitionModel<DocumentClient, DocumentClient> cachedUsed() {
    return onEvent(CachedMetadataDocumentUsed).to(States.Done)
        .assembleInput()
        .trigger(AuthorizationOfDocumentClientRequested).with(d -> d).on(Authorization).identifiedBy(newEntityId())
        .output(Tuple2::t1);
  }

  private TransitionModel<Authorizations.Request, Authorizations.Request> fetchRequested() {
    return onEvent(MetadataDocumentFetchRequested).to(States.Fetching)
        .assemble(c -> tuple(c.input(), DispatchContext.of(c)))
        .trigger(fetches.requestDispatched()).withReactive(d -> fetches.input(d.t2(), d.t1())).on(fetches.outbox()).identifiedBy(newEntityId())
        .output(d -> d.t1().t1());
  }

  private static TransitionModel<Refusal, Refusal> refused() {
    return onEvent(MetadataDocumentRefused).to(States.Done).severity(Severity.Warning)
        .assembleInput()
        .trigger(Replies.ReplyCreated).with(d -> Reply.error(400, "invalid_client", "The metadata document of the client is invalid: " + d.reason())).on(Request).identifiedBy(entityIdFromSession())
        .output(Tuple2::t1);
  }

  /// Looks up the client of a valid document, which it creates or changes. Two first documents of a client fetched at
  /// the same time both claim its client id, which the store refuses for the second, whose session is then calculated
  /// again from the start, so that it finds the client the first created.
  private static TransitionModel<Fetched, Void> validated() {
    return onEvent(MetadataDocumentValidated).to(States.Done)
        .assembleInput()
        .trigger(Clients.ClientLookedUp).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.request().clientId()))
        .map(d -> tuple(d.t1(), found(d.t2())))
        .when(d -> d.t2() != null).then(fetchedAgain(), Tuple2::t1)
        .otherwise(fetched(), Tuple2::t1);
  }

  private static TransitionModel<Fetched, Fetched> fetched() {
    return onEvent(MetadataDocumentFetched).to(States.Done)
        .assemble(c -> tuple(c.input(), EntityId.newId()))
        .trigger(ClientIdClaimed).with(d -> d.t1().request().clientId()).on(ClientIds).identifiedBy(d -> newEntityId(d.t2()))
        .trigger(ClientDocumentCached).with(d -> d.t1().t1().registration()).on(Client).identifiedBy(d -> newEntityId(d.t1().t2()))
        .trigger(AuthorizationOfDocumentClientRequested).with(d -> new DocumentClient(d.t1().t1().t1().request(), d.t1().t1().t1().registration())).on(Authorization).identifiedBy(newEntityId())
        .output(d -> d.t1().t1().t1().t1());
  }

  private static TransitionModel<Fetched, Fetched> fetchedAgain() {
    return onEvent(MetadataDocumentFetchedAgain).to(States.Done)
        .assembleInput()
        .trigger(ClientDocumentCached).with(Fetched::registration).on(Client).identifiedBy(d -> idEvent(ClientIdClaimed, d.request().clientId()))
        .trigger(AuthorizationOfDocumentClientRequested).with(d -> new DocumentClient(d.t1().request(), d.t1().registration())).on(Authorization).identifiedBy(newEntityId())
        .output(d -> d.t1().t1());
  }

  /// The registration of a client looked up, or null if there is none. isRejected() marks a rejected read as handled.
  private static Registration found(ProcessResult<Registration> client) {
    if (client.isRejected() || !client.isAccepted())
      return null;
    return client.accepted().event().getUnmarshalledData();
  }

  /// Whether the document of a client, as it was last fetched, may still be used
  ///
  /// @param now the time in seconds since the epoch
  private static boolean isFresh(Registration registration, long now) {
    return registration.expiresAt() != null && registration.expiresAt() > now;
  }

  private static Received received(HttpResponse<String> response) {
    Headers headers = response.headers();
    List<String> cacheControl = headers.allValues("Cache-Control");
    return new Received(
        response.body(),
        cacheControl.isEmpty() ? null : String.join(",", cacheControl),
        headers.firstValue("Expires").orElse(null),
        headers.firstValue("Date").orElse(null),
        headers.firstValue("Age").orElse(null)
    );
  }

  private static Validation validation(Authorizations.Request request, Received received, long now) {
    Validated<Registration> registration = registration(request.clientId(), received.body(), expiresAt(now, received));
    return registration.isInvalid() ?
        new Validation(request, null, registration.invalidReason()) :
        new Validation(request, registration.validValue(), null);
  }

  /// When a document received now is to be fetched again, in seconds since the epoch: as its `Cache-Control` or
  /// `Expires` header says, section 5.2, between now and [#MaxCacheLifetime] from now, or [#DefaultCacheLifetime] from
  /// now if it has neither. A document of `no-store` or `no-cache` is fetched again the next time it is needed. Its
  /// client is still as it says until then, as the token endpoint uses the document a client was last fetched with.
  static long expiresAt(long now, Received received) {
    Long lifetime = lifetime(received, now);
    long seconds = lifetime != null ? lifetime : DefaultCacheLifetime.toSeconds();
    return now + Math.clamp(seconds, 0, MaxCacheLifetime.toSeconds());
  }

  /// The seconds a response may be cached for by its caching headers, or null if it has none, RFC 9111 section 4.2.1
  ///
  /// @param now when the response was received, in seconds since the epoch, which stands for its `Date` if it has none
  ///            or an invalid one, RFC 9110 section 6.6.1
  private static Long lifetime(Received received, long now) {
    if (received.cacheControl() != null) {
      Long maxAge = null;
      for (String directive : received.cacheControl().toLowerCase(Locale.ROOT).split(",")) {
        String name = directive.strip();
        int equals = name.indexOf('=');
        String value = equals >= 0 ? name.substring(equals + 1).strip().replace("\"", "") : null;
        name = equals >= 0 ? name.substring(0, equals).strip() : name;
        if (name.equals("no-store") || name.equals("no-cache"))
          return 0L;
        if (name.equals("max-age") && value != null) {
          try {
            maxAge = Long.parseLong(value);
          } catch (NumberFormatException e) {
            // An invalid max-age is a response which is stale, RFC 9111 section 4.2.1
            return 0L;
          }
        }
      }
      if (maxAge != null)
        return maxAge - age(received);
    }
    if (received.expires() != null) {
      try {
        long expires = ZonedDateTime.parse(received.expires(), DateTimeFormatter.RFC_1123_DATE_TIME).toEpochSecond();
        return expires - date(received, now) - age(received);
      } catch (DateTimeParseException e) {
        // An invalid Expires is a time in the past, RFC 9111 section 5.3
        return 0L;
      }
    }
    return null;
  }

  /// The `Date` of the response, in seconds since the epoch, or when it was received if it has none or an invalid one
  private static long date(Received received, long now) {
    if (received.date() == null)
      return now;
    try {
      return ZonedDateTime.parse(received.date(), DateTimeFormatter.RFC_1123_DATE_TIME).toEpochSecond();
    } catch (DateTimeParseException e) {
      return now;
    }
  }

  private static long age(Received received) {
    try {
      return received.age() != null ? Math.max(0, Long.parseLong(received.age().strip())) : 0;
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  /// Whether the character is a control character, or a format character, e.g. a bidirectional override such as U+202E,
  /// which could make the consent page read otherwise than it says
  private static boolean isControl(int codePoint) {
    return Character.isISOControl(codePoint) || Character.getType(codePoint) == Character.FORMAT;
  }

  /// The registration of the client of a Client ID Metadata Document, section 4.1, with the metadata of RFC 7591, or why
  /// it is invalid. Members it doesn't know are ignored, RFC 7591 section 2, and so is `scope`, as a document can't give
  /// its client scopes: its tokens have the scopes the sign-in of the user grants.
  ///
  /// @param clientId  the client id, the URL the document was fetched from
  /// @param body      the document
  /// @param expiresAt when the document is to be fetched again, in seconds since the epoch
  static Validated<Registration> registration(String clientId, String body, long expiresAt) {
    if (body == null || body.isEmpty())
      return Validated.invalid("The document is empty");
    if (body.getBytes(UTF_8).length > MaxDocumentBytes)
      return Validated.invalid("The document is larger than " + MaxDocumentBytes + " bytes");
    JsonNode document;
    try {
      document = DataType.objectMapper.readTree(body);
    } catch (JacksonException e) {
      return Validated.invalid("The document is not JSON");
    }
    if (document == null || !document.isObject())
      return Validated.invalid("The document is not a JSON object");
    JsonNode id = optional(document, "client_id");
    if (id == null || !id.isString() || !id.asString().equals(clientId))
      return Validated.invalid("client_id must be the URL of the document, " + clientId);
    JsonNode name = optional(document, "client_name");
    if (name != null && (!name.isString() || name.asString().isBlank() || name.asString().length() > MaxClientNameLength || name.asString().codePoints().anyMatch(MetadataDocuments::isControl)))
      return Validated.invalid("client_name must be a string of 1 to " + MaxClientNameLength + " characters, not blank and without control or format characters");
    List<String> redirectUris = strings(optional(document, "redirect_uris"));
    if (redirectUris == null || redirectUris.isEmpty())
      return Validated.invalid("redirect_uris must be an array of one or more strings");
    redirectUris = redirectUris.stream().distinct().toList();
    if (redirectUris.stream().anyMatch(uri -> !Clients.isValidRedirectUri(uri)))
      return Validated.invalid("redirect_uris must be absolute https URIs without fragments, or http URIs of the local host, of at most " + Clients.maxRedirectUriLength + " characters");
    List<String> grantTypes = optional(document, "grant_types") != null ? strings(optional(document, "grant_types")) : List.of(Clients.AuthorizationCode);
    if (grantTypes == null)
      return Validated.invalid("grant_types must be an array of strings");
    grantTypes = grantTypes.stream().distinct().toList();
    // A token of the client credentials grant, or a token exchanged, would be anyone's who publishes a document
    if (!grantTypes.contains(Clients.AuthorizationCode) || !List.of(Clients.AuthorizationCode, Clients.RefreshToken).containsAll(grantTypes))
      return Validated.invalid("grant_types must be " + Clients.AuthorizationCode + ", and " + Clients.RefreshToken + " if the client likes");
    JsonNode responseTypes = optional(document, "response_types");
    if (responseTypes != null && !List.of("code").equals(strings(responseTypes)))
      return Validated.invalid("response_types must be code");
    JsonNode method = optional(document, "token_endpoint_auth_method");
    String authMethod = method == null ? Clients.None : method.isString() ? method.asString() : "";
    // The document is public, so its client can't have a secret, section 4.1
    if (!authMethod.equals(Clients.None) && !authMethod.equals(Clients.PrivateKeyJwt))
      return Validated.invalid("token_endpoint_auth_method must be " + Clients.None + " or " + Clients.PrivateKeyJwt + ", as a client of a public document can't have a secret");
    if (optional(document, "client_secret") != null)
      return Validated.invalid("client_secret is not for a client of a public document");
    // The identity provider fetches nothing but the document, so that a client id makes it call one URL only
    if (optional(document, "jwks_uri") != null)
      return Validated.invalid("jwks_uri is not supported: give the public keys with jwks");
    JsonNode jwks = optional(document, "jwks");
    String publicKeys = null;
    if (authMethod.equals(Clients.PrivateKeyJwt)) {
      if (jwks == null || !jwks.isObject() || (publicKeys = Clients.publicKeys(jwks.toString())) == null)
        return Validated.invalid("jwks must be a JWK set of at most 10 public RSA keys of 2048 to 4096 bits or EC keys of the curve P-256, with unique key ids, for private_key_jwt");
    } else if (jwks != null) {
      return Validated.invalid("jwks are only for the token_endpoint_auth_method private_key_jwt");
    }
    JsonNode dpopBound = optional(document, "dpop_bound_access_tokens");
    if (dpopBound != null && !dpopBound.isBoolean())
      return Validated.invalid("dpop_bound_access_tokens must be a boolean");
    return Validated.valid(new Registration(
        clientId,
        null,
        null,
        List.of(),
        null,
        grantTypes,
        redirectUris,
        authMethod,
        publicKeys,
        Map.of(),
        dpopBound != null && dpopBound.asBoolean(),
        null,
        List.of(),
        null,
        name != null ? name.asString() : null,
        expiresAt
    ));
  }

  /// The member of the document, or null if it is absent or null, as RFC 7591 clients may send every member they know
  private static JsonNode optional(JsonNode document, String name) {
    JsonNode member = document.get(name);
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

}
