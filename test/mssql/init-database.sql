-- Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
-- The users and rights of the tests in the database work, run connected to it, after test/mssql/init-server.sql has
-- created it and the logins
IF DATABASE_PRINCIPAL_ID('testuser') IS NULL
    CREATE USER [testuser] FOR LOGIN [testlogin]
IF DATABASE_PRINCIPAL_ID('Test') IS NULL
    CREATE ROLE [Test]
ALTER ROLE [Test] ADD MEMBER [testuser]
-- The tests' migrations, which create schemas and their tables, and grant Test access to them. They own what they
-- create, which lets them grant it. Nothing else, as the password is in the checkout: not db_owner, whose CONTROL of
-- the database would also let it create external data sources that connect out of the container.
IF DATABASE_PRINCIPAL_ID('testadmin') IS NULL
    CREATE USER [testadmin] FOR LOGIN [testadmin]
GRANT CREATE SCHEMA, CREATE TABLE TO [testadmin]
GO
