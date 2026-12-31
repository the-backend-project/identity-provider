package com.github.thxmasj.backend.identityprovider.diagrams;

import com.github.thxmasj.backend.core.EntityType;
import com.github.thxmasj.backend.diagram.EntityRelationshipDiagramFormatter;
import com.github.thxmasj.backend.diagram.StateDiagramFormatter;
import com.github.thxmasj.backend.http.outbox.JdkHttpClient;
import com.github.thxmasj.backend.identityprovider.Authorizations;
import com.github.thxmasj.backend.identityprovider.Clients;
import com.github.thxmasj.backend.identityprovider.MetadataDocuments;
import com.github.thxmasj.backend.identityprovider.Tokens;
import com.github.thxmasj.backend.identityprovider.api.Inbox;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/// Draws the diagrams of `docs/identity-provider.md` into `docs/images`: the state diagrams of the clients, the client
/// registrations, the token requests, the authorizations and the metadata document fetches, and the ER diagram of the entity types of the API. Run
/// from the repository root, in a clone of the repository: each diagram is signed `generated from <class>@<revision>`,
/// with the class its model is in and the commit checked out, which is followed by `-dirty` if the working tree has
/// changes.
public final class Main {

  private static final String directory = "docs/images/";
  private static final String name = "com.github.thxmasj.backend.identityprovider";

  private Main() {}

  public static void main(String[] args) throws IOException {
    var revision = revision();
    // The lifetimes are configuration, and don't change the entity type
    var tokenLifetime = Duration.ofMinutes(5);
    stateDiagram(".Client", Clients.Client, Clients.class, revision);
    stateDiagram(".ClientRegistration", Clients.ClientRegistration, Clients.class, revision);
    stateDiagram(".TokenRequest", Tokens.tokenRequest(new Tokens.Lifetimes(tokenLifetime, Duration.ofDays(1), null)), Tokens.class, revision);
    stateDiagram(".Authorization", Authorizations.Authorization, Authorizations.class, revision);
    // The HTTP client fetching the documents doesn't change the entity type
    stateDiagram(".MetadataDocumentFetch", new MetadataDocuments(new JdkHttpClient()).entityType(), MetadataDocuments.class, revision);
    System.out.println(new EntityRelationshipDiagramFormatter(name, Inbox.inbox(tokenLifetime).entityTypes())
        .compact()
        .generatedFrom(Inbox.class.getName(), revision)
        .formatToImage(directory));
  }

  /// Named after the package of the domain, as an entity type created with `EntityType.of` would be named after the
  /// package of the core library
  private static void stateDiagram(String suffix, EntityType entityType, Class<?> source, String revision)
      throws IOException {
    var formatter = new StateDiagramFormatter(entityType).generatedFrom(source.getName(), revision);
    System.out.println(formatter.formatToImage(new File(directory, name + suffix + ".svg")));
  }

  /// The commit checked out, abbreviated, followed by `-dirty` if the working tree has changes
  private static String revision() throws IOException {
    var commit = git("rev-parse", "--short", "HEAD");
    return git("status", "--porcelain").isEmpty() ? commit : commit + "-dirty";
  }

  private static String git(String... arguments) throws IOException {
    var command = new ArrayList<String>();
    command.add("git");
    command.addAll(List.of(arguments));
    var git = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
    String output;
    try (var input = git.getInputStream()) {
      output = new String(input.readAllBytes(), StandardCharsets.UTF_8).strip();
    }
    try {
      if (git.waitFor() != 0)
        throw new IOException(String.join(" ", command) + " failed with exit code " + git.exitValue()
            + ": the diagrams are drawn in a clone of the repository, to be signed with its revision");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IOException("Interrupted while waiting for git", e);
    }
    return output;
  }

}
