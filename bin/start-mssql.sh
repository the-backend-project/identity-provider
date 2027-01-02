#!/bin/sh
# Starts SQL Server for the tests on port 11433, and sets it up with test/mssql/init-server.sql and init-database.sql
# Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
#
#   bin/start-mssql.sh [image]
set -e

# The Azure SQL Database container, in preview, which is built for amd64 and arm64. It is only tagged latest, so the
# digest of its "manifest list" pins the version.
# > docker buildx imagetools inspect mcr.microsoft.com/mssql/azure-sql-db-server:latest
# This is the only place the image is pinned: a new digest is changed in the-backend-project/agents, whose sync brings
# it into the repositories.
image=mcr.microsoft.com/mssql/azure-sql-db-server:latest@sha256:a3591ad6a6b0e47e768de141cd211c0bef2bf0b739cec0ff21b777894d6b411a

# With the argument image, prints the image and exits, before anything else, for the Java kit's cache of the images
# (docker-sbx/java/java.yaml), which runs this script from main of agents on its own, without the rest of the checkout.
if [ "${1:-}" = image ]; then
  echo "$image"
  exit 0
fi

cd "$(dirname "$0")/.."
. test/database.sh

check_unchanged
replace_existing mssql
step "pulling $image"
pull "$image"

# The password of sa is random, and only used to set up the database. The tests log in as testadmin and testlogin (see
# test/mssql/init-server.sql), which can't change the server's settings or use its other rights, as sa could. The password
# must have characters of three of the classes uppercase, lowercase, digits and symbols, or the server doesn't start.
# The hex digits alone may all be digits (about once in 3.4 million), so the fixed prefix provides all three.
password="Aa0$(openssl rand -hex 16)"

# A server that isn't set up is removed again, as nobody has its password and starting it anew needs the name, also
# when docker run fails after creating it. Its log is shown first, as removing the container removes the log.
trap 'docker logs --tail 50 mssql >&2 2> /dev/null; docker rm -f mssql > /dev/null 2>&1' EXIT
trap 'exit 130' INT TERM

# Not removed when it stops (no --rm), so that the log of a server that exits is still there to show. The next start
# replaces a stopped server, after asking.
step "starting the server"
docker run \
  --detach \
  --name=mssql \
  --publish=11433:1433 \
  --env=ACCEPT_EULA=Y \
  --env=MSSQL_SA_PASSWORD="$password" \
  "$image" > /dev/null

# sqlcmd of the image runs in the server's container, as sa, and reads the password from the environment. -C trusts the
# server's own certificate, and -b fails on an error in the SQL.
step "waiting for the server to accept logins"
attempts=0
until docker exec --env=SQLCMDPASSWORD="$password" mssql \
  /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b -l 1 -Q 'SELECT 1' > /dev/null 2>&1; do
  # A server that exits, e.g. as its container lacks memory, doesn't start again, so there's no point in waiting for it
  if [ "$(docker container inspect --format '{{.State.Running}}' mssql 2> /dev/null)" != true ]; then
    echo "mssql init: the server exited. Its log:" >&2
    exit 1
  fi
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 120 ]; then
    echo "mssql init: server not ready after 2 minutes" >&2
    exit 1
  fi
  sleep 1
done

# The database is set up connected to it, as USE can't switch to another database in Azure SQL Database
step "setting up the server with test/mssql/init-server.sql and init-database.sql"
docker exec -i --env=SQLCMDPASSWORD="$password" mssql \
  /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b < test/mssql/init-server.sql
docker exec -i --env=SQLCMDPASSWORD="$password" mssql \
  /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b -d work < test/mssql/init-database.sql

trap - EXIT INT TERM
step "ready"
