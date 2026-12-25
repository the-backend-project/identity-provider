package com.github.thxmasj.backend.identityprovider.api;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Tokens;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/// The resources of clients, and the audience of the subject tokens of token exchanges, without the database
public class ResourcesTest {

  @Test
  public void resourcesAreNormalizedAsTheMcpAuthorizationSpecAsks() {
    assertThat(Clients.normalized("HTTPS://MCP.Example.com:443/mcp/")).isEqualTo("https://mcp.example.com/mcp");
    assertThat(Clients.normalized("https://mcp.example.com/")).isEqualTo("https://mcp.example.com");
    assertThat(Clients.normalized("http://localhost:80/Path/A?q=B")).isEqualTo("http://localhost/Path/A?q=B");
    assertThat(Clients.normalized("https://mcp.example.com:8443/mcp")).isEqualTo("https://mcp.example.com:8443/mcp");
    assertThat(Clients.normalized("URN:Example:Resource")).isEqualTo("urn:Example:Resource");
    // A host java.net.URI doesn't take for a host name, as a service name in Docker with an underscore
    assertThat(Clients.normalized("HTTP://Orders_API:80/mcp/")).isEqualTo("http://orders_api/mcp");
    assertThat(Clients.normalized("http://user@Orders_API:8080/mcp")).isEqualTo("http://user@orders_api:8080/mcp");
    assertThat(Clients.normalized("https://[::1]:443/mcp")).isEqualTo("https://[::1]/mcp");
    assertThat(Clients.normalized("https://[::1]:8443/mcp")).isEqualTo("https://[::1]:8443/mcp");
    // An empty query is none, RFC 3986 section 6.2.3
    assertThat(Clients.normalized("https://mcp.example.com/mcp?")).isEqualTo("https://mcp.example.com/mcp");
    // A port is read as a number, as the library that verifies the audience reads it
    assertThat(Clients.normalized("https://mcp.example.com:0443/mcp")).isEqualTo("https://mcp.example.com/mcp");
    // A client id is as it is
    assertThat(Clients.normalized("Orders-API")).isEqualTo("Orders-API");
    // A resource whose normalized form is no URI is no resource, and is as it is, to be refused
    assertThat(Clients.isValidResource("x:/")).isFalse();
    assertThat(Clients.normalized("x:/")).isEqualTo("x:/");
  }

  @Test
  public void aSubjectTokenWhichHasExpiredIsToldFromOneWhichIsNotValid() {
    var keys = new Keys(Keys.generate(), URI.create("https://idp.example.com"), Clock.systemUTC());
    var otherKeys = new Keys(Keys.generate(), URI.create("https://idp.example.com"), Clock.systemUTC());
    long now = Instant.now().getEpochSecond();
    String expired = keys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now - 600, now - 300, null, null, "https://mcp.example.com", null));
    String expiredOfOthers = otherKeys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now - 600, now - 300, null, null, "https://mcp.example.com", null));

    assertThat(keys.subjectToken(expired)).isEmpty();
    assertThat(keys.invalidSubjectToken(expired)).isEqualTo("The subject token has expired");
    assertThat(keys.invalidSubjectToken(expiredOfOthers)).isEqualTo("The subject token is not a valid access token of the identity provider");
    assertThat(keys.invalidSubjectToken("not a token")).isEqualTo("The subject token is not a valid access token of the identity provider");
  }

  @Test
  public void aTokenForNoResourceHasNoAudience() {
    var keys = new Keys(Keys.generate(), URI.create("https://idp.example.com"), Clock.systemUTC());
    long now = Instant.now().getEpochSecond();

    Tokens.SubjectToken forNoResource = keys.subjectToken(keys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now, now + 300, null, null, null, null))).orElseThrow();
    Tokens.SubjectToken forResource = keys.subjectToken(keys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now, now + 300, null, null, "https://mcp.example.com", null))).orElseThrow();

    assertThat(forNoResource.audience()).isEmpty();
    assertThat(forResource.audience()).containsExactly("https://mcp.example.com");
  }

}
