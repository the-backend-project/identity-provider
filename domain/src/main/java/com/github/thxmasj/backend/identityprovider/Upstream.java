package com.github.thxmasj.backend.identityprovider;

import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import java.util.Collection;
import java.util.regex.Pattern;

/// An upstream OpenID Connect provider users sign in with.
///
/// The `sub` of a user is the provider's id and the `sub` at the provider, `<id>|<sub>`, so that the subjects are
/// unique across the providers, as two providers may give the same `sub` to different users. A provider which keeps
/// the subjects gives its users the `sub` at the provider as it is, as the only provider of an identity provider did
/// before it had several, so that its users keep their subjects. At most one provider may keep them.
///
/// @param id            the id of the provider, which users choose it by and which is part of the subjects of its users,
///                      or null for the only provider of an identity provider configured with a single one, which keeps
///                      the subjects
/// @param name          the name of the provider shown to users, e.g. on the buttons they choose it with
/// @param client        the client of the provider, which creates the authorization URL and the token request and
///                      verifies the ID token
/// @param keepsSubjects whether the users of the provider get the `sub` at the provider as it is
public record Upstream(String id, String name, OpenIdConnectClient client, boolean keepsSubjects) {

  /// The longest `sub`, OpenID Connect Core section 2
  static final int MaxSubjectLength = 255;

  private static final Pattern idPattern = Pattern.compile("[a-z0-9]{1,30}");

  public Upstream {
    if (id != null && !isValidId(id))
      throw new IllegalArgumentException("An upstream provider's id must be 1 to 30 lowercase letters and digits");
    if (id == null && !keepsSubjects)
      throw new IllegalArgumentException("An upstream provider without an id keeps the subjects");
  }

  /// The upstream provider of an identity provider configured with a single one, which keeps the subjects
  public static Upstream only(OpenIdConnectClient client) {
    return new Upstream(null, null, client, true);
  }

  /// Whether the id is one an upstream provider can have: 1 to 30 lowercase letters and digits, so that it can be part
  /// of the names of environment variables and of the path of its callback as it is
  public static boolean isValidId(String id) {
    return id != null && idPattern.matcher(id).matches();
  }

  /// The `sub` of a user of the provider, which may be longer than a `sub` may be, see [#isSubjectTooLong(String)]
  ///
  /// @param upstreamSubject the `sub` of the user at the provider
  public String subject(String upstreamSubject) {
    return keepsSubjects ? upstreamSubject : id + "|" + upstreamSubject;
  }

  /// Whether the `sub` the provider gives a user is longer than the 255 characters a `sub` may be, OpenID Connect Core
  /// section 2, as `<id>|` before the `sub` at the provider may make it. Such a user isn't signed in.
  ///
  /// @param subject the `sub` the provider gives the user, see [#subject(String)]
  static boolean isSubjectTooLong(String subject) {
    return subject.length() > MaxSubjectLength;
  }

  /// Whether the `sub` the provider gives a user is one another of the providers gives its users, `<id>|<sub>`, which
  /// only a provider keeping the subjects can give, e.g. an Auth0 tenant's `apple|…` beside a provider with the id
  /// `apple`. Such a user isn't signed in, so that two users never get the same subject.
  ///
  /// @param subject   the `sub` the provider gives the user, see [#subject(String)]
  /// @param upstreams all the upstream providers
  boolean isSubjectOfAnother(String subject, Collection<Upstream> upstreams) {
    return keepsSubjects && upstreams.stream()
        .anyMatch(other -> other.id() != null && !other.id().equals(id) && subject.startsWith(other.id() + "|"));
  }

}
