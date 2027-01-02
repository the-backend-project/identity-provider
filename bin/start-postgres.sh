#!/bin/sh
# Starts PostgreSQL for the tests on port 15432, and sets it up with test/postgres/init.sql
# Copied from the-backend-project/agents into each repository that uses its shared files: change it there.
#
#   bin/start-postgres.sh [image]
set -e

# Support multiple architectures using the digest for the "manifest list".
# > docker buildx imagetools inspect postgres:18.4
# This is the only place the image is pinned: a new digest is changed in the-backend-project/agents, whose sync brings
# it into the repositories.
image=postgres:18.4@sha256:a02db8cac496f15b094798a38254f14d6e00741f709360e5e00bb6668ea31636

# With the argument image, prints the image and exits, before anything else, for the Java kit's cache of the images
# (docker-sbx/java/java.yaml), which runs this script from main of agents on its own, without the rest of the checkout.
if [ "${1:-}" = image ]; then
  echo "$image"
  exit 0
fi

cd "$(dirname "$0")/.."
. test/database.sh

check_unchanged
replace_existing postgres
pull "$image"

# The password of postgres is random, and only used to set up the database. The tests log in as testadmin and
# testlogin (see test/postgres/init.sql), which can't run commands in the container, as postgres could with
# COPY ... TO PROGRAM.
password="$(openssl rand -hex 16)"

# The image trusts TCP connections from the container's own loopback without a password, and some container runtimes,
# e.g. rootless Podman with older versions of pasta, hand connections to the published port over that loopback. Those
# would get in as postgres with any password, so connections over TCP need a password.
docker run \
  --rm \
  --detach \
  --name=postgres \
  --publish=15432:5432 \
  --env=POSTGRES_PASSWORD="$password" \
  --env=POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  "$image" > /dev/null

# A server that isn't set up is removed again, as nobody has its password and starting it anew needs the name. Its log
# is shown first, as removing the container removes the log.
trap 'docker logs --tail 50 postgres >&2; docker rm -f postgres > /dev/null 2>&1' EXIT
trap 'exit 130' INT TERM

# Connect over TCP, as the server only listens on its Unix socket while the image initialises it
attempts=0
until docker exec --env=PGPASSWORD="$password" postgres psql -h 127.0.0.1 -U postgres -c 'SELECT 1' > /dev/null 2>&1; do
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 120 ]; then
    echo "postgres init: server not ready after 2 minutes" >&2
    exit 1
  fi
  echo "postgres init: server not yet ready"
  sleep 1
done

docker exec -i --env=PGPASSWORD="$password" postgres \
  psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 < test/postgres/init.sql
trap - EXIT INT TERM
echo "postgres database initialized"
