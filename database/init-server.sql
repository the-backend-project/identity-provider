-- Provisions the database for local runs. In other environments the platform provides the database, and the identity
-- provider only needs a login which is member of the role given to the migrate admin process.
--
-- This part runs on master, and creates the logins and the database. init-database.sql then sets up the database,
-- connected to it, as the local server is an Azure SQL Database, where USE can't switch to another database. Both can
-- be run again.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp')
    CREATE LOGIN [idp] WITH PASSWORD = '$(IDP_PASSWORD)'
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp_backoffice')
    CREATE LOGIN [idp_backoffice] WITH PASSWORD = '$(IDP_BACKOFFICE_PASSWORD)'
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'idp_admin')
    CREATE LOGIN [idp_admin] WITH PASSWORD = '$(IDP_ADMIN_PASSWORD)'
GO
-- CREATE DATABASE must be the only statement of its batch in Azure SQL Database, which EXEC gives it
IF DB_ID('identity_provider') IS NULL
    EXEC ('CREATE DATABASE [identity_provider] COLLATE Norwegian_100_CS_AS_SC_UTF8')
GO
