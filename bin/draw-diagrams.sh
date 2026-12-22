#!/bin/sh
# Draws the diagrams of docs/identity-provider.md into docs/images, from the entity types of the domain and the API.
# Run it after changing them, and commit the diagrams. Needs Graphviz (dot).
set -e
cd "$(dirname "$0")/.."
mvn -B -q package -am -pl :identity-provider-diagrams -DskipTests "$@"
java -jar diagrams/target/identity-provider-diagrams.jar
