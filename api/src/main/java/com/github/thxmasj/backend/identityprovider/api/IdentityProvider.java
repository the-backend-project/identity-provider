package com.github.thxmasj.backend.identityprovider.api;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.stream.Collectors.toMap;

import com.github.thxmasj.backend.core.DataType;
import com.github.thxmasj.backend.core.JsonLinesListener;
import com.github.thxmasj.backend.core.Migration;
import com.github.thxmasj.backend.core.StateMachine;
import com.github.thxmasj.backend.core.database.DataSourceBuilder;
import com.github.thxmasj.backend.core.database.Database;
import com.github.thxmasj.backend.http.HttpResponse;
import com.github.thxmasj.backend.http.inbox.HttpInbox;
import com.github.thxmasj.backend.http.inbox.HttpServer;
import com.github.thxmasj.backend.http.inbox.NettyHttpServer;
import com.github.thxmasj.backend.http.inbox.OpenIdConnectClient;
import com.github.thxmasj.backend.http.inbox.Secrets;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.api.Config.BootstrapClient;
import com.github.thxmasj.backend.identityprovider.api.ImportedClients.ImportedClient;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/// An OAuth 2.0 authorization server for the client credentials grant, and an OpenID Connect provider for the
/// authorization code flow, built with the HTTP inbox and the state machine. Clients are registered by other clients,
/// and the first one is bootstrapped from the configuration. Users sign in with an upstream OpenID Connect provider.
///
/// Usage:
///
/// - `identity-provider-api` serves HTTP on `$PORT` until terminated.
/// - `identity-provider-api migrate` creates the database schema and exits. Run it as a one-off admin process before
/// serving.
/// - `identity-provider-api generate-key` prints a JWK set with a new signing key, for `$SIGNING_KEYS`.
///
/// A process which resolves the configuration otherwise, e.g. the signing keys from a key vault, runs the identity
/// provider with [#run(String\[\], Map)] and the environment it has resolved.
public final class IdentityProvider {

  private IdentityProvider() {}

  public static void main(String[] args) {
    run(args, System.getenv());
  }

  /// Runs a command as [#main(String\[\])] does, configured by the environment variables of `env` rather than of the
  /// process. Exits the process if serving fails to start.
  public static void run(String[] args, Map<String, String> env) {
    long t0 = System.nanoTime();
    String command = args.length == 0 ? "serve" : args[0];
    if (command.equals("generate-key")) {
      System.out.println(Keys.generate());
      return;
    }
    switch (command) {
      case "serve" -> {
        Config config = Config.forServing(env);
        // Invalid keys fail before connecting to the database
        Keys keys = keys(config, Clock.systemUTC());
        StateMachine stateMachine;
        HttpInbox inbox;
        HttpServer.Listening server;
        try {
          OpenIdConnectClient upstream = config.upstream() != null ? upstream(config.upstream(), config.issuer()) : null;
          if (upstream != null)
            discover(upstream, config.upstream());
          inbox = inbox(config, keys, upstream);
          stateMachine = stateMachine(config, inbox);
        } catch (RuntimeException e) {
          e.printStackTrace();
          System.exit(1);
          return;
        }
        try {
          if (config.bootstrapClient() != null)
            bootstrap(stateMachine, inbox, config.bootstrapClient());
          importClients(stateMachine, inbox, config.clients());
          server = serve(stateMachine, inbox, config.port());
        } catch (RuntimeException e) {
          // The workers of the state machine would keep the process running without serving
          e.printStackTrace();
          System.exit(1);
          return;
        }
        System.out.println("Listening on port " + server.port() + " after " + Duration.ofNanos(System.nanoTime() - t0).toMillis() + " ms");
        // A container runtime stops the process with SIGTERM, which runs the shutdown hooks
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
          try {
            server.close();
            System.out.println("Stopped listening");
          } catch (RuntimeException e) {
            System.err.println("Failed to stop listening: " + e);
          }
          try {
            stateMachine.close();
            System.out.println("Stopped state machine");
          } catch (Exception e) {
            System.err.println("Failed to stop state machine: " + e);
          }
        }));
        server.awaitClosed();
      }
      // Reads only the settings of the database, and waits for it if it is not available yet
      case "migrate" -> Migration.run(env, Config.DefaultSchema);
      default -> {
        System.err.println("Usage: identity-provider-api [serve|migrate|generate-key]");
        System.exit(2);
      }
    }
  }

  /// The inbox of the identity provider, with the keys tokens are signed and verified with
  ///
  /// @param upstream the client of the provider users sign in with, or null if users can't sign in
  static HttpInbox inbox(Config config, Keys keys, OpenIdConnectClient upstream) {
    var importedSecretHashes = config.clients().stream().collect(toMap(ImportedClient::clientId, ImportedClient::secretHash));
    return Inbox.inbox(config.tokenLifetime(), keys, upstream, importedSecretHashes, new JdkHttpClient());
  }

  /// @param inbox the inbox of the identity provider, see [#inbox(Config, Keys, OpenIdConnectClient)]
  public static StateMachine stateMachine(Config config, HttpInbox inbox) {
    Database database = Database.named(config.database());
    return new StateMachine(
        null,
        inbox.entityTypes(),
        new DataSourceBuilder(database, config.databaseConfig()).buildPooled(),
        null, // The schema is created by the migrate admin process
        config.schema(),
        null,
        Clock.systemUTC(),
        // Writes the events to stdout for monitoring, e.g. the refused token requests as warnings
        new JsonLinesListener()
    );
  }

  static Keys keys(Config config, Clock clock) {
    return new Keys(config.signingKeys(), config.issuer(), config.audience(), clock);
  }

  /// The client of the upstream provider, which is discovered before serving, see
  /// [#discover(OpenIdConnectClient, Config.Upstream)]
  static OpenIdConnectClient upstream(Config.Upstream upstream, URI issuer) {
    return new OpenIdConnectClient(upstream.client(issuer));
  }

  /// Discovers the upstream provider before serving, as the response to an authorization request is created at once
  /// with its URL. Waits for an upstream provider that is unavailable, as it may be starting itself, e.g. from zero
  /// instances, until the timeout of the configuration, and fails at once if it is misconfigured.
  private static void discover(OpenIdConnectClient client, Config.Upstream upstream) {
    long t0 = System.nanoTime();
    client.discover(upstream.timeout())
        .onErrorMap(e -> new IllegalStateException("The upstream provider of UPSTREAM_ISSUER can't be used: " + e.getMessage(), e))
        .block();
    System.out.println("Discovered the upstream provider " + upstream.issuer() + " after " + Duration.ofNanos(System.nanoTime() - t0).toMillis() + " ms");
  }

  /// Serves the inbox, whose requests handle the credentials themselves, so it has no filter in front of it
  static HttpServer.Listening serve(StateMachine stateMachine, HttpInbox inbox, int port) {
    return new NettyHttpServer(stateMachine, inbox).listen(port);
  }

  /// Registers the bootstrap client with the registration scope, unless its client id is taken. A taken client id is
  /// most likely the bootstrap client registered by an earlier start, whose secret is kept.
  public static void bootstrap(StateMachine stateMachine, HttpInbox inbox, BootstrapClient client) {
    var body = Map.of("client_id", client.id(), "scope", Clients.RegistrationScope);
    HttpResponse<byte[]> response = register(stateMachine, inbox, "bootstrap", body, client.id(), Secrets.hash(client.secret()));
    switch (response.statusCode()) {
      case 201 -> System.out.println("Registered bootstrap client " + client.id());
      case 409 -> System.out.println("Bootstrap client " + client.id() + " is already registered. Its secret is not changed.");
      default -> throw new IllegalStateException(
          "Failed to register bootstrap client " + client.id() + ": " + response.statusCode() + " " + new String(response.body(), UTF_8)
      );
    }
  }

  /// Registers the imported clients whose client ids are not taken. A registered client is kept as is, whatever the
  /// configuration says now.
  static void importClients(StateMachine stateMachine, HttpInbox inbox, List<ImportedClient> clients) {
    int registered = 0;
    for (ImportedClient client : clients) {
      var body = new LinkedHashMap<String, Object>();
      body.put("client_id", client.clientId());
      if (!client.scope().isEmpty())
        body.put("scope", client.scope());
      if (client.subject() != null)
        body.put("subject", client.subject());
      body.put("grant_types", client.grantTypes());
      if (!client.redirectUris().isEmpty())
        body.put("redirect_uris", client.redirectUris());
      HttpResponse<byte[]> response = register(stateMachine, inbox, "import", body, ImportedClients.Registrar, ImportedClients.secretHash(client));
      String name = client.clientId() + (client.name() != null ? " (" + client.name() + ")" : "");
      switch (response.statusCode()) {
        case 201 -> registered++;
        case 409 -> System.out.println("Imported client " + name + " is already registered and is kept as is");
        default -> throw new IllegalStateException(
            "Failed to import client " + name + ": " + response.statusCode() + " " + new String(response.body(), UTF_8)
        );
      }
    }
    if (!clients.isEmpty())
      System.out.println("Imported " + clients.size() + " clients, of which " + registered + " were registered now");
  }

  /// Registers a client as the registrar, by a registration of the identity provider itself
  private static HttpResponse<byte[]> register(StateMachine stateMachine, HttpInbox inbox, String correlationId, Map<String, ?> body, String registrar, String secretHash) {
    var request = Endpoints.internalRegistration(registrar, secretHash, DataType.objectMapper.writeValueAsBytes(body));
    return stateMachine.onEvent(inbox.trigger().withCorrelationId(correlationId), request)
        // First event is the triggered event, second is the response event
        .skip(1)
        .next()
        .map(event -> HttpResponse.raw(event.getUnmarshalledData()))
        .timeout(Duration.ofSeconds(30))
        .block();
  }

}
