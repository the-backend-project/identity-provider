-- The users, roles and rights in the database identity_provider, run connected to it once init-server.sql has
-- created it and the logins
IF DATABASE_PRINCIPAL_ID('idp') IS NULL
    CREATE USER [idp] FOR LOGIN [idp]
IF DATABASE_PRINCIPAL_ID('IdentityProvider') IS NULL
    CREATE ROLE [IdentityProvider]
ALTER ROLE [IdentityProvider] ADD MEMBER [idp]
GO
-- The backoffice of the identity provider, which has a schema of its own and may only read that of the identity
-- provider, as its migrate admin process grants its role
IF DATABASE_PRINCIPAL_ID('idp_backoffice') IS NULL
    CREATE USER [idp_backoffice] FOR LOGIN [idp_backoffice]
IF DATABASE_PRINCIPAL_ID('IdentityProviderBackoffice') IS NULL
    CREATE ROLE [IdentityProviderBackoffice]
ALTER ROLE [IdentityProviderBackoffice] ADD MEMBER [idp_backoffice]
GO
-- The migrate admin processes, which create the schemas and their tables, and grant the roles access to them. They own
-- what they create, which lets them grant it, and need no other rights. The deployment to Azure gives the migrate
-- admin process the same rights (see https://github.com/the-backend-project/deploy-azure).
IF DATABASE_PRINCIPAL_ID('idp_admin') IS NULL
    CREATE USER [idp_admin] FOR LOGIN [idp_admin]
GRANT CREATE SCHEMA, CREATE TABLE TO [idp_admin]
GO
