-- Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
CREATE DATABASE work;
CREATE ROLE "Test";
CREATE ROLE testlogin LOGIN PASSWORD 'Please_hide_me!' IN ROLE "Test";
-- The tests' migrations, which create schemas and their tables, and grant Test access to them. They own what they
-- create, which lets them grant it. Nothing else, as the password is in the checkout: not superuser, not
-- pg_execute_server_program, and not the owner of the database.
CREATE ROLE testadmin LOGIN PASSWORD 'Please_hide_me_too!';
GRANT CREATE ON DATABASE work TO testadmin;
