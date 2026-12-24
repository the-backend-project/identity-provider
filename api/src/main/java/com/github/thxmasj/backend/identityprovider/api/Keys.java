package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.http.inbox.AccessTokenVerifier;
import com.github.thxmasj.backend.http.inbox.AccessTokenVerifier.AccessToken;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/// The keys the tokens are signed with. Access tokens are JWTs as profiled by RFC 9068, and ID tokens those of OpenID
/// Connect Core section 2, both signed with RS256.
final class Keys {

  /// The `typ` of an access token, RFC 9068 section 2.1
  private static final JOSEObjectType accessTokenType = new JOSEObjectType("at+jwt");

  private final JWKSet keys;
  private final RSAKey signingKey;
  private final URI issuer;
  private final AccessTokenVerifier verifier;
  private final Clock clock;

  Keys(String jwkSet, URI issuer, Clock clock) {
    try {
      this.keys = JWKSet.parse(jwkSet);
    } catch (ParseException e) {
      throw new IllegalArgumentException("The signing keys are not a JWK set: " + e.getMessage());
    }
    if (keys.getKeys().isEmpty())
      throw new IllegalArgumentException("The signing keys are empty");
    for (JWK key : keys.getKeys()) {
      if (!(key instanceof RSAKey rsaKey) || !rsaKey.isPrivate() || key.getKeyID() == null)
        throw new IllegalArgumentException("The signing keys must be private RSA keys with key ids");
    }
    this.signingKey = (RSAKey) keys.getKeys().getFirst();
    this.issuer = issuer;
    this.verifier = new AccessTokenVerifier(keys.toPublicJWKSet().toString(), issuer, null, clock);
    this.clock = clock;
  }

  /// A JWK set with a new private key, for the `generate-key` command
  static String generate() {
    try {
      RSAKey key = new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).keyIDFromThumbprint(true).generate();
      return new JWKSet(key).toString(false);
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  URI issuer() {
    return issuer;
  }

  /// The clock the tokens are verified with, and the client assertions
  Clock clock() {
    return clock;
  }

  /// The public keys, served as the JWK set of the issuer
  String publicKeys() {
    return keys.toPublicJWKSet().toString();
  }

  /// The access token, with the claims of its client, which are never those the identity provider sets, see
  /// [com.github.thxmasj.backend.identityprovider.Clients#reservedClaims]. Its `aud` is the resource or client id of the
  /// client it is for, and a token for none, which is for the identity provider itself, has no `aud`.
  String sign(Tokens.IssuedToken token) {
    var claims = new JWTClaimsSet.Builder();
    token.claims().forEach(claims::claim);
    claims
        .issuer(issuer.toString())
        .subject(token.subject())
        .claim("client_id", token.clientId())
        .claim("scope", token.scope())
        .jwtID(token.id())
        .issueTime(Date.from(Instant.ofEpochSecond(token.issuedAt())))
        .expirationTime(Date.from(Instant.ofEpochSecond(token.expiresAt())));
    if (token.audience() != null)
      claims.audience(token.audience());
    // Bound to the key of the client by DPoP, RFC 9449 section 6.1
    if (token.jkt() != null)
      claims.claim("cnf", Map.of("jkt", token.jkt()));
    // The client which exchanged the token, RFC 8693 section 4.1
    if (token.act() != null)
      claims.claim("act", token.act());
    var jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).type(accessTokenType).keyID(signingKey.getKeyID()).build(),
        claims.build()
    );
    try {
      jwt.sign(new RSASSASigner(signingKey));
    } catch (JOSEException e) {
      throw new IllegalStateException("Failed to sign access token", e);
    }
    return jwt.serialize();
  }

  String sign(Tokens.IdToken token) {
    var claims = new JWTClaimsSet.Builder()
        .issuer(issuer.toString())
        .subject(token.subject())
        .audience(token.audience())
        .issueTime(Date.from(Instant.ofEpochSecond(token.issuedAt())))
        .expirationTime(Date.from(Instant.ofEpochSecond(token.expiresAt())))
        .claim("auth_time", token.authTime());
    if (token.nonce() != null)
      claims.claim("nonce", token.nonce());
    if (token.email() != null) {
      claims.claim("email", token.email());
      claims.claim("email_verified", token.emailVerified());
    }
    if (token.name() != null)
      claims.claim("name", token.name());
    var jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID(signingKey.getKeyID()).build(),
        claims.build()
    );
    try {
      jwt.sign(new RSASSASigner(signingKey));
    } catch (JOSEException e) {
      throw new IllegalStateException("Failed to sign ID token", e);
    }
    return jwt.serialize();
  }

  /// The `jti` of an access token which [#verify(String)] has found valid
  static Optional<String> tokenId(String token) {
    try {
      return Optional.ofNullable(SignedJWT.parse(token).getJWTClaimsSet().getJWTID());
    } catch (ParseException e) {
      return Optional.empty();
    }
  }

  /// The claims of an access token issued by this identity provider, if it is valid. The audience is not checked here:
  /// the callers check it as they need, as [#verifyForIdentityProvider(String)] does, and the token exchange, which
  /// checks a subject token's audience against the exchanging client.
  Optional<AccessToken> verify(String token) {
    return verifier.verify(token);
  }

  /// The claims of an access token for the identity provider itself, its UserInfo endpoint and client registration: a
  /// valid one, as [#verify(String)] finds it, without an audience. A token for a resource is for that service alone,
  /// as RFC 8707 and RFC 9068 expect, so it is refused here, even if its scopes would be enough.
  Optional<AccessToken> verifyForIdentityProvider(String token) {
    return verify(token).filter(_ -> hasNoAudience(token));
  }

  private static boolean hasNoAudience(String token) {
    try {
      List<String> audience = SignedJWT.parse(token).getJWTClaimsSet().getAudience();
      return audience == null || audience.isEmpty();
    } catch (ParseException e) {
      return false;
    }
  }

  /// Why a subject token is not one [#subjectToken(String)] accepts, for the event log: that it has expired, if it is
  /// an access token of the identity provider, signed with one of its keys, which has expired, or else that it is not
  /// a valid access token of the identity provider. The signature is verified last, and only of a token which has
  /// expired.
  String invalidSubjectToken(String token) {
    try {
      SignedJWT jwt = SignedJWT.parse(token);
      JWTClaimsSet claims = jwt.getJWTClaimsSet();
      Date expiresAt = claims.getExpirationTime();
      String keyId = jwt.getHeader().getKeyID();
      if (expiresAt != null && !expiresAt.toInstant().isAfter(clock.instant())
          && accessTokenType.equals(jwt.getHeader().getType())
          && JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())
          && issuer.toString().equals(claims.getIssuer())
          && keyId != null && keys.getKeyByKeyId(keyId) instanceof RSAKey key
          && jwt.verify(new RSASSAVerifier(key.toRSAPublicKey())))
        return "The subject token has expired";
    } catch (ParseException | JOSEException e) {
      // Not a JWT, or not signed with a key of the identity provider
    }
    return "The subject token is not a valid access token of the identity provider";
  }

  /// The claims of the subject token of a token exchange, if it is an access token issued by this identity provider
  /// which is valid, as [#verify(String)] finds it, whatever its audience, which the token exchange checks. A token
  /// bound by DPoP has the thumbprint of its key, so that the token exchange can bind the token it issues too.
  Optional<Tokens.SubjectToken> subjectToken(String token) {
    Optional<AccessToken> verified = verify(token);
    if (verified.isEmpty())
      return Optional.empty();
    try {
      SignedJWT jwt = SignedJWT.parse(token);
      if (!accessTokenType.equals(jwt.getHeader().getType()))
        return Optional.empty();
      JWTClaimsSet claims = jwt.getJWTClaimsSet();
      var clientClaims = new LinkedHashMap<String, Object>(claims.getClaims());
      clientClaims.keySet().removeAll(Clients.reservedClaims);
      return Optional.of(new Tokens.SubjectToken(
          claims.getJWTID(),
          claims.getSubject(),
          claims.getStringClaim("client_id"),
          claims.getStringClaim("scope"),
          claims.getAudience(),
          claims.getExpirationTime().toInstant().getEpochSecond(),
          claims.getJSONObjectClaim("act"),
          clientClaims,
          verified.get().jkt()
      ));
    } catch (ParseException e) {
      return Optional.empty();
    }
  }

}
