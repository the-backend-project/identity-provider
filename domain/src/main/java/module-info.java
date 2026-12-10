module com.github.thxmasj.backend.identityprovider {
  // The entities answer the requests that trigger events on them on the requests of the inbox
  requires transitive com.github.thxmasj.backend.http.inbox;
  // The code of the upstream provider is redeemed by an outbox request
  requires transitive com.github.thxmasj.backend.http.outbox;
  requires com.nimbusds.jose.jwt;

  // Exported to every module, as the template of card payments is: any API or process of the application may be built
  // on the domain, and Jackson reads the data of its events
  exports com.github.thxmasj.backend.identityprovider;
}
