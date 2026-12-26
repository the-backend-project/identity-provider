// The backoffice of the application reads its entities with the entity types of the API. It is not a dependency, so
// the compiler would warn that it is not found.
@SuppressWarnings("module")
module com.github.thxmasj.backend.identityprovider.api {
  requires com.github.thxmasj.backend.identityprovider;
  requires com.github.thxmasj.backend.http.inbox;
  requires com.nimbusds.jose.jwt;
  requires spring.security.crypto;
  // The Client ID Metadata Documents are fetched with a NettyHttpClient, from public addresses only, as Netty's
  // asynchronous DNS resolver gives them
  requires reactor.netty.http;
  requires io.netty.common;
  requires io.netty.transport;
  requires io.netty.resolver;
  requires io.netty.resolver.dns;
  // The databases are found by the core with the service loader, as selected by configuration
  requires com.github.thxmasj.backend.database.mssql;
  requires com.github.thxmasj.backend.database.pgsql.jdbc;

  exports com.github.thxmasj.backend.identityprovider.api to com.github.thxmasj.backend.identityprovider.backoffice;
}
