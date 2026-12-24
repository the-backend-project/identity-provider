package com.github.thxmasj.backend.identityprovider.api;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.Scopes;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.security.crypto.bcrypt.BCrypt;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/// Clients declared in the configuration with the BCrypt hashes of their secrets, e.g. those of Spring Security's
/// BCryptPasswordEncoder, so the clients of another identity provider keep their secrets when moved here.
///
/// The BCrypt hashes are kept by the [Endpoints] and never enter the event log. An imported client is registered with
/// the SHA-256 hash of its BCrypt hash as its secret hash, which the token endpoint passes on for a secret that matches
/// the BCrypt hash. A secret which does not match gets a secret hash which can't match any, so presenting the BCrypt hash itself
/// as the secret does not authenticate.
final class ImportedClients {

  /// The client id of the registrar of imported clients, which no client can have
  static final String Registrar = "(import)";

  /// The secret hash passed on for an imported client whose secret does not match, which no hash can be equal to
  static final String Mismatch = "(mismatch)";

  private static final Pattern bcryptHash = Pattern.compile("\\$2[aby]\\$(0[4-9]|[12][0-9]|3[01])\\$[./A-Za-z0-9]{53}");
  private static final Set<String> fields = Set.of("client_id", "secret_hash", "subject", "scope", "client_name", "grant_types", "redirect_uris", "resource", "token_exchange_targets", "default_resource");

  private ImportedClients() {}

  /// @param secretHash the BCrypt hash of the client's secret
  /// @param subject    the `sub` of the client's tokens, or null for its client id
  /// @param scope      the space separated scopes of the client, possibly empty
  /// @param name         a name for people, which is only logged
  /// @param grantTypes   the grant types of the client, the client credentials grant if not given
  /// @param redirectUris the redirect URIs of the client, for the authorization code grant
  /// @param resource     the resource of the client, or null for none
  /// @param tokenExchangeTargets the targets of the client, for the token exchange grant
  /// @param defaultResource the resource its tokens are for when it names none, or null for none
  record ImportedClient(String clientId, String secretHash, String subject, String scope, String name, List<String> grantTypes, List<String> redirectUris, String resource, List<String> tokenExchangeTargets, String defaultResource) {}

  /// The client as it is registered, by the member `registered_client` of the refusal of its registration as its client
  /// id is taken (see [Clients#RegisteredClient]), with its secret hash and name from the configuration, which aren't
  /// in it
  static ImportedClient asRegistered(ImportedClient client, JsonNode registered) {
    List<String> grantTypes = textList(registered.get("grant_types"));
    return new ImportedClient(
        client.clientId(),
        client.secretHash(),
        text(registered.get("subject")),
        Objects.requireNonNullElse(text(registered.get("scope")), ""),
        client.name(),
        grantTypes.isEmpty() ? List.of(Clients.ClientCredentials) : grantTypes,
        textList(registered.get("redirect_uris")),
        text(registered.get("resource")),
        textList(registered.get("token_exchange_targets")),
        text(registered.get("default_resource"))
    );
  }

  /// The differences of a client registered before from the configuration, which are kept as registered, e.g.
  /// `resource https://a.example.com, not https://b.example.com as configured`, in the order of the fields
  static List<String> differences(ImportedClient registered, ImportedClient configured) {
    var differences = new ArrayList<String>();
    difference(differences, "subject", registered.subject(), configured.subject());
    difference(differences, "scope", Set.copyOf(Scopes.parse(registered.scope())), Set.copyOf(Scopes.parse(configured.scope())), registered.scope(), configured.scope());
    difference(differences, "grant_types", Set.copyOf(registered.grantTypes()), Set.copyOf(configured.grantTypes()), registered.grantTypes(), configured.grantTypes());
    difference(differences, "redirect_uris", Set.copyOf(registered.redirectUris()), Set.copyOf(configured.redirectUris()), registered.redirectUris(), configured.redirectUris());
    difference(differences, "resource", registered.resource(), configured.resource());
    difference(differences, "token_exchange_targets", Set.copyOf(registered.tokenExchangeTargets()), Set.copyOf(configured.tokenExchangeTargets()), registered.tokenExchangeTargets(), configured.tokenExchangeTargets());
    difference(differences, "default_resource", registered.defaultResource(), configured.defaultResource());
    return differences;
  }

  private static void difference(List<String> differences, String field, String registered, String configured) {
    difference(differences, field, registered, configured, registered, configured);
  }

  /// Adds the difference of the field if the values compared differ, with the values shown
  private static void difference(List<String> differences, String field, Object registered, Object configured, Object registeredShown, Object configuredShown) {
    if (!Objects.equals(registered, configured))
      differences.add(field + " " + shown(registeredShown) + ", not " + shown(configuredShown) + " as configured");
  }

  private static String shown(Object value) {
    return switch (value) {
      case null -> "none";
      case String string when string.isEmpty() -> "none";
      case List<?> list when list.isEmpty() -> "none";
      case List<?> list -> String.join(" ", list.stream().map(String::valueOf).toList());
      default -> value.toString();
    };
  }

  private static String text(JsonNode node) {
    return node != null && node.isString() ? node.asString() : null;
  }

  private static List<String> textList(JsonNode node) {
    if (node == null || !node.isArray())
      return List.of();
    var strings = new ArrayList<String>();
    for (JsonNode element : node)
      if (element.isString())
        strings.add(element.asString());
    return List.copyOf(strings);
  }

  /// The warnings for the imported clients whose default resource is the resource of no imported client, as they are
  /// registered. Their token requests without a resource are refused, unless a client registered through
  /// `POST /clients` has it, which the registration doesn't check, so that clients can be registered in any order.
  ///
  /// @param clients   the imported clients as they are registered, now or before, see [#asRegistered(ImportedClient, JsonNode)]
  static List<String> unknownDefaultResources(List<ImportedClient> clients) {
    Set<String> resources = clients.stream().map(ImportedClient::resource).filter(Objects::nonNull).collect(Collectors.toSet());
    return clients.stream()
        .filter(client -> client.defaultResource() != null && !resources.contains(client.defaultResource()))
        .map(client -> "the default_resource " + client.defaultResource() + " of imported client " + client.clientId()
            + " is the resource of no imported client as registered, so its token requests without a resource are refused unless a client registered through POST /clients has it")
        .toList();
  }

  /// The clients of the environment variable CLIENTS_FILE, a path to a JSON array of clients, or of CLIENTS, the JSON
  /// array itself
  static List<ImportedClient> fromEnvironment(Map<String, String> env) {
    String file = blankToNull(env.get("CLIENTS_FILE"));
    String inline = blankToNull(env.get("CLIENTS"));
    if (file != null && inline != null)
      throw new IllegalArgumentException("Environment variables CLIENTS_FILE and CLIENTS can't both be set");
    if (file != null) {
      try {
        return parse(Files.readString(Path.of(file)), "CLIENTS_FILE " + file);
      } catch (IOException e) {
        throw new IllegalArgumentException("Failed to read CLIENTS_FILE " + file + ": " + e.getMessage(), e);
      }
    }
    if (inline != null)
      return parse(inline, "CLIENTS");
    return List.of();
  }

  /// The clients of a JSON array, e.g.
  /// `[{"client_id": "orders", "secret_hash": "$2a$10$...", "subject": "urn:orders", "scope": "orders:read"}]`
  static List<ImportedClient> parse(String json, String source) {
    JsonNode array;
    try {
      array = DataType.objectMapper.readTree(json);
    } catch (JacksonException e) {
      throw new IllegalArgumentException(source + " is not JSON: " + e.getOriginalMessage());
    }
    if (array == null || !array.isArray())
      throw new IllegalArgumentException(source + " is not a JSON array");
    var clients = new ArrayList<ImportedClient>();
    var clientIds = new HashSet<String>();
    var resources = new HashSet<String>();
    for (int i = 0; i < array.size(); i++) {
      ImportedClient client = client(array.get(i), source + " [" + i + "]");
      if (!clientIds.add(client.clientId()))
        throw new IllegalArgumentException(source + " [" + i + "]: client_id " + client.clientId() + " is duplicated");
      if (client.resource() != null && !resources.add(client.resource()))
        throw new IllegalArgumentException(source + " [" + i + "]: resource " + client.resource() + " is duplicated");
      clients.add(client);
    }
    return List.copyOf(clients);
  }

  private static ImportedClient client(JsonNode node, String source) {
    if (node == null || !node.isObject())
      throw new IllegalArgumentException(source + " is not a JSON object");
    Set<String> unknown = node.propertyNames().stream().filter(name -> !fields.contains(name)).collect(Collectors.toSet());
    if (!unknown.isEmpty())
      throw new IllegalArgumentException(source + " has unknown fields " + unknown + ", only " + fields + " are allowed");
    String clientId = string(node, "client_id", source);
    if (!Clients.isValidClientId(clientId))
      throw new IllegalArgumentException(source + ": client_id must be 1 to 100 of the characters A-Z, a-z, 0-9, '.', '_', '~' and '-'");
    String secretHash = string(node, "secret_hash", source);
    if (secretHash == null || !bcryptHash.matcher(secretHash).matches())
      throw new IllegalArgumentException(source + ": secret_hash of " + clientId + " must be a BCrypt hash ($2a$, $2b$ or $2y$)");
    String subject = string(node, "subject", source);
    if (subject != null && !Clients.isValidSubject(subject))
      throw new IllegalArgumentException(source + ": subject of " + clientId + " must be 1 to " + Clients.maxSubjectLength + " characters, not blank and without control characters");
    String scope = string(node, "scope", source);
    if (scope != null && !scope.isEmpty() && !Scopes.isValid(scope))
      throw new IllegalArgumentException(source + ": scope of " + clientId + " must be a space separated list of scopes");
    String resource = string(node, "resource", source);
    if (resource != null && !Clients.isValidResource(resource))
      throw new IllegalArgumentException(source + ": resource of " + clientId + " must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    String defaultResource = string(node, "default_resource", source);
    if (defaultResource != null && !Clients.isValidResource(defaultResource))
      throw new IllegalArgumentException(source + ": default_resource of " + clientId + " must be an absolute URI without a fragment, of at most " + Clients.maxResourceLength + " characters");
    List<String> grantTypes = strings(node, "grant_types", source);
    List<String> redirectUris = strings(node, "redirect_uris", source);
    List<String> targets = strings(node, "token_exchange_targets", source);
    grantTypes = grantTypes != null ? grantTypes.stream().distinct().toList() : List.of(Clients.ClientCredentials);
    redirectUris = redirectUris != null ? redirectUris.stream().distinct().toList() : List.of();
    String invalidGrant = Clients.invalidGrant(grantTypes, redirectUris, targets != null ? targets : List.of());
    if (invalidGrant != null)
      throw new IllegalArgumentException(source + ": " + invalidGrant + ", for " + clientId);
    targets = targets != null ? targets.stream().map(Clients::normalized).distinct().toList() : List.of();
    return new ImportedClient(clientId, secretHash, subject, scope != null ? scope : "", string(node, "client_name", source), grantTypes, redirectUris, Clients.normalized(resource), targets, Clients.normalized(defaultResource));
  }

  /// The strings of an array field, or null if it is absent or null
  private static List<String> strings(JsonNode node, String field, String source) {
    JsonNode value = node.get(field);
    if (value == null || value.isNull())
      return null;
    if (!value.isArray())
      throw new IllegalArgumentException(source + ": " + field + " must be an array of strings");
    var strings = new ArrayList<String>();
    for (JsonNode element : value) {
      if (!element.isString())
        throw new IllegalArgumentException(source + ": " + field + " must be an array of strings");
      strings.add(element.asString());
    }
    return strings;
  }

  /// The string value of a field, or null if it is absent or null
  private static String string(JsonNode node, String field, String source) {
    JsonNode value = node.get(field);
    if (value == null || value.isNull())
      return null;
    if (!value.isString())
      throw new IllegalArgumentException(source + ": " + field + " must be a string");
    return value.asString();
  }

  /// The hash of the secret an imported client is registered with
  static String secretHash(ImportedClient client) {
    return Secrets.hash(client.secretHash());
  }

  /// The secret hash to pass on for a secret presented for an imported client with the BCrypt hash
  static String secretHash(String secret, String bcryptHash) {
    return BCrypt.checkpw(secret, bcryptHash) ? Secrets.hash(bcryptHash) : Mismatch;
  }

  private static String blankToNull(String value) {
    return value == null || value.isBlank() ? null : value;
  }

}
