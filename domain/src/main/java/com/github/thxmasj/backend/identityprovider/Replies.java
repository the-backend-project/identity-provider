package com.github.thxmasj.backend.identityprovider;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.http.inbox.ResponseEventType;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/// The replies the entities of the identity provider answer the requests that trigger events on them with, on the
/// requests of the inbox, whichever they are. The API routes its requests to the entities, and makes its responses of
/// the replies.
public interface Replies {

  /// A JSON reply to a request, with the status of the response, as the status of an OAuth 2.0 and OpenID Connect
  /// response is part of the protocols
  ///
  /// @param tokenType the `token_type` of the access token the reply refuses, `Bearer` or `DPoP`, whose scheme the
  ///                  challenge of the response is of, or null if it refuses none
  record Reply(int status, String body, String tokenType) {

    public Reply(int status, String body) {
      this(status, body, null);
    }

    public static Reply json(int status, Object body) {
      return new Reply(status, DataType.objectMapper.writeValueAsString(body));
    }

    public static Reply error(int status, String error, String description) {
      return new Reply(status, errorBody(error, description));
    }

    /// An error with members beside `error` and `error_description`, which OAuth lets an error response have, for a
    /// caller to read what the description says for people
    public static Reply error(int status, String error, String description, Map<String, ?> members) {
      var body = new LinkedHashMap<String, Object>();
      body.put("error", error);
      body.put("error_description", description);
      body.putAll(members);
      return json(status, body);
    }

    /// The refusal of an access token of the token type, as section 3 of RFC 6750 and section 7.1 of RFC 9449 say
    public static Reply tokenError(int status, String error, String description, String tokenType) {
      return new Reply(status, errorBody(error, description), tokenType);
    }

    private static String errorBody(String error, String description) {
      var body = new LinkedHashMap<String, String>();
      body.put("error", error);
      body.put("error_description", description);
      return DataType.objectMapper.writeValueAsString(body);
    }

  }

  /// A redirect of the user to a client, with the code if the user signed in
  record Redirect(String redirectUri, Map<String, String> parameters) {}

  ResponseEventType<Reply> ReplyCreated = new ResponseEventType<>(
      "Reply created",
      UUID.fromString("9e5b3d1f-7a28-4c64-8f0b-2d6e9a4c1b57"),
      DataType.json(Reply.class)
  );

}
