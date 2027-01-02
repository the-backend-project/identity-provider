-- Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
-- The logins and the database of the tests, run on master. test/mssql/init-database.sql then sets up the database,
-- connected to it, as the server is an Azure SQL Database, where USE can't switch to another database. Both can be
-- run again, also after a run that failed half way.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'testlogin')
    CREATE LOGIN [testlogin] WITH PASSWORD = 'Please_hide_me!'
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'testadmin')
    CREATE LOGIN [testadmin] WITH PASSWORD = 'Please_hide_me_too!'
GO
-- CREATE DATABASE must be the only statement of its batch in Azure SQL Database, which EXEC gives it
IF DB_ID('work') IS NULL
    EXEC ('CREATE DATABASE [work] COLLATE Norwegian_100_CS_AS_SC_UTF8')
GO
