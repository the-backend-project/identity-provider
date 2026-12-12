package com.github.thxmasj.backend.identityprovider;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.util.List;

/// The public keys a client of `private_key_jwt` registers, and the signatures of its client assertions made with
/// them. A client signs with RS256, PS256 or ES256, with RSA keys of 2048 to 4096 bits or EC keys of the curve P-256.
final class ClientKeys {

  /// The algorithms a client may sign its client assertions with
  static final List<JWSAlgorithm> algorithms = Clients.assertionSigningAlgorithms.stream().map(JWSAlgorithm::parse).toList();

  /// The most keys a client may register, enough to rotate them
  static final int maxKeys = 10;
  /// The sizes of the moduli of the RSA keys a client may register, of which the largest bounds the time verifying a
  /// signature takes
  static final int minModulusBits = 2048, maxModulusBits = 4096;
  /// The largest public exponent of an RSA key a client may register, as verifying a signature with a large one takes
  /// as long as signing. Keys have 65537, of 17 bits.
  static final int maxExponentBits = 32;

  private ClientKeys() {}

  /// Whether the JWT is signed by one of the keys, with an algorithm of [#algorithms]. The key is the one of the key id
  /// of the JWT. Each key without a key id is tried if the JWT has a key id no key has, as many clients set a key id
  /// whether or not their key was registered with one, and each key if the JWT has none.
  static boolean verifies(String jwt, String jwks) {
    if (jwt == null || jwks == null)
      return false;
    try {
      SignedJWT signed = SignedJWT.parse(jwt);
      JWSAlgorithm algorithm = signed.getHeader().getAlgorithm();
      if (!algorithms.contains(algorithm))
        return false;
      String keyId = signed.getHeader().getKeyID();
      List<JWK> keys = JWKSet.parse(jwks).getKeys();
      List<JWK> candidates = keyId == null ? keys : keys.stream().filter(key -> keyId.equals(key.getKeyID())).toList();
      if (candidates.isEmpty())
        candidates = keys.stream().filter(key -> key.getKeyID() == null).toList();
      for (JWK key : candidates) {
        JWSVerifier verifier = verifier(key, algorithm);
        if (verifier != null && signed.verify(verifier))
          return true;
      }
      return false;
    } catch (ParseException | JOSEException e) {
      return false;
    }
  }

  /// The verifier of signatures of the algorithm with the key, or null if the key isn't for the algorithm
  private static JWSVerifier verifier(JWK key, JWSAlgorithm algorithm) throws JOSEException {
    if (key.getAlgorithm() != null && !key.getAlgorithm().equals(algorithm))
      return null;
    if (!isForVerification(key))
      return null;
    if (key instanceof RSAKey rsa && !algorithm.equals(JWSAlgorithm.ES256))
      return new RSASSAVerifier(rsa);
    if (key instanceof ECKey ec && algorithm.equals(JWSAlgorithm.ES256) && Curve.P_256.equals(ec.getCurve()))
      return new ECDSAVerifier(ec);
    return null;
  }

  /// Whether the key may verify signatures by its use and its operations, RFC 7517 sections 4.2 and 4.3, which are
  /// unrestricted if absent
  private static boolean isForVerification(JWK key) {
    return (key.getKeyUse() == null || KeyUse.SIGNATURE.equals(key.getKeyUse()))
        && (key.getKeyOperations() == null || key.getKeyOperations().contains(KeyOperation.VERIFY));
  }

  /// The length of the modulus of the key, of which [RSAKey#size()] counts the bytes it is encoded in, leading zeros too
  private static int modulusBits(RSAKey key) {
    try {
      return key.toRSAPublicKey().getModulus().bitLength();
    } catch (JOSEException e) {
      return 0;
    }
  }

  /// The public keys of a JWK set a client registers: at most [#maxKeys] public RSA keys of [#minModulusBits] to
  /// [#maxModulusBits] bits with a public exponent of at most [#maxExponentBits] bits, or EC keys of P-256, for
  /// verifying signatures, with key ids which are unique if there are several keys
  ///
  /// @return the JWK set of the public keys, without other members, or null if it isn't valid
  static String validated(String jwks) {
    JWKSet set;
    try {
      set = JWKSet.parse(jwks);
    } catch (ParseException e) {
      return null;
    }
    List<JWK> keys = set.getKeys();
    if (keys.isEmpty() || keys.size() > maxKeys)
      return null;
    if (keys.size() > 1 && keys.stream().map(JWK::getKeyID).anyMatch(id -> id == null))
      return null;
    if (keys.stream().map(JWK::getKeyID).filter(id -> id != null).distinct().count() != keys.stream().map(JWK::getKeyID).filter(id -> id != null).count())
      return null;
    for (JWK key : keys) {
      if (key.isPrivate())
        return null;
      if (!isForVerification(key))
        return null;
      // A key of an algorithm of another type of key could verify no signature
      JWSAlgorithm algorithm = key.getAlgorithm() != null ? JWSAlgorithm.parse(key.getAlgorithm().getName()) : null;
      boolean valid = key instanceof RSAKey rsa && modulusBits(rsa) >= minModulusBits && modulusBits(rsa) <= maxModulusBits
          && rsa.getPublicExponent().decodeToBigInteger().bitLength() <= maxExponentBits
          && (algorithm == null || algorithm.equals(JWSAlgorithm.RS256) || algorithm.equals(JWSAlgorithm.PS256))
          || key instanceof ECKey ec && Curve.P_256.equals(ec.getCurve())
          && (algorithm == null || algorithm.equals(JWSAlgorithm.ES256));
      if (!valid)
        return null;
    }
    return new JWKSet(keys).toString(true);
  }

}
