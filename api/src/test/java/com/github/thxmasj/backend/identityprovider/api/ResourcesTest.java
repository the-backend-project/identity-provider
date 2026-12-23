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
    // A client id is as it is
    assertThat(Clients.normalized("Orders-API")).isEqualTo("Orders-API");
  }

  @Test
  public void theConfiguredAudienceIsNotAnAudienceOfASubjectToken() {
    var keys = new Keys(Keys.generate(), URI.create("https://idp.example.com"), "https://api.example.com", Clock.systemUTC());
    long now = Instant.now().getEpochSecond();

    Tokens.SubjectToken forNoResource = keys.subjectToken(keys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now, now + 300, null, null, null, null))).orElseThrow();
    Tokens.SubjectToken forResource = keys.subjectToken(keys.sign(new Tokens.IssuedToken(UUID.randomUUID().toString(), "a", "a", "x", now, now + 300, null, null, "https://mcp.example.com", null))).orElseThrow();

    assertThat(forNoResource.audience()).isEmpty();
    assertThat(forResource.audience()).containsExactly("https://mcp.example.com");
  }

}
