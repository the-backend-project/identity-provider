-- Provisions the database for local runs. In other environments the platform provides the database, and the identity
-- provider only needs a login which is member of the role given to the migrate admin process.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp')
    CREATE LOGIN [idp] WITH PASSWORD = '$(IDP_PASSWORD)'
IF DB_ID('identity_provider') IS NULL
    CREATE DATABASE [identity_provider] COLLATE Norwegian_100_CS_AS_SC_UTF8
GO
USE [identity_provider]
IF DATABASE_PRINCIPAL_ID('idp') IS NULL
    CREATE USER [idp] FOR LOGIN [idp]
IF DATABASE_PRINCIPAL_ID('IdentityProvider') IS NULL
    CREATE ROLE [IdentityProvider]
ALTER ROLE [IdentityProvider] ADD MEMBER [idp]
GO
-- The backoffice of the identity provider, which has a schema of its own and may only read that of the identity
-- provider, as its migrate admin process grants its role
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp_backoffice')
    CREATE LOGIN [idp_backoffice] WITH PASSWORD = '$(IDP_BACKOFFICE_PASSWORD)'
GO
USE [identity_provider]
IF DATABASE_PRINCIPAL_ID('idp_backoffice') IS NULL
    CREATE USER [idp_backoffice] FOR LOGIN [idp_backoffice]
IF DATABASE_PRINCIPAL_ID('IdentityProviderBackoffice') IS NULL
    CREATE ROLE [IdentityProviderBackoffice]
ALTER ROLE [IdentityProviderBackoffice] ADD MEMBER [idp_backoffice]
GO
-- The migrate admin processes, which create the schemas and their tables, and grant the roles access to them. They own
-- what they create, which lets them grant it, and need no other rights. On Azure the migrate admin process runs as the
-- server administrator instead (see docs/azure-functions.md and issue #412).
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp_admin')
    CREATE LOGIN [idp_admin] WITH PASSWORD = '$(IDP_ADMIN_PASSWORD)'
GO
USE [identity_provider]
IF DATABASE_PRINCIPAL_ID('idp_admin') IS NULL
    CREATE USER [idp_admin] FOR LOGIN [idp_admin]
GRANT CREATE SCHEMA, CREATE TABLE TO [idp_admin]
GO
