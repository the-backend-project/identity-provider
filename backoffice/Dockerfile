# Builds the backoffice of the identity provider as a native executable and packages it in an image from scratch.
# Build from the repository root:
#
#   docker build -f modules/apps/identity-provider/backoffice/Dockerfile -t identity-provider-backoffice .

# GraalVM Community 25 (multi-arch index digest), the Java version the libraries target.
FROM ghcr.io/graalvm/native-image-community:25i5-25.0.5.0.3-ol10@sha256:2800b5bd11cbb9bf11c92591d05ea37d9a735522bdc0e86827302d998843ad79 AS build

# Maven Central is much faster than archive.apache.org, and keeps every release.
ARG MAVEN_VERSION=3.10.0
ARG MAVEN_SHA512=908b1501bfb420bf7c8affb855534a9c407fd6099367bfb9f2f2dcb8e9799102bffb84518cde74c679bd76870247c6528683abdd620581bffa90f95d92d175aa
RUN curl -fsSL -o /tmp/maven.tar.gz https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/${MAVEN_VERSION}/apache-maven-${MAVEN_VERSION}-bin.tar.gz \
 && echo "${MAVEN_SHA512}  /tmp/maven.tar.gz" | sha512sum -c - \
 && tar -xzf /tmp/maven.tar.gz -C /opt \
 && rm /tmp/maven.tar.gz
ENV PATH=/opt/apache-maven-${MAVEN_VERSION}/bin:$PATH

WORKDIR /src
# .dockerignore leaves out everything but the poms and the main sources of the libraries and apps, so that a change to
# anything else, such as the documentation or a test, doesn't build the image again. A change to the main sources of any
# library or app does, also of one the image isn't built from. The cache mount keeps the dependencies between builds,
# also when a pom changed. maven.test.skip doesn't compile the tests either, and the profile image makes the test-jar of
# core that the other modules' test dependencies are resolved to.
#
# The checksums of every dependency are verified against .mvn/checksums. A release sets the version of the modules to
# its own, at which the modules depending on each other have no recorded checksums, so it sets
# TRUSTED_CHECKSUMS_FAIL_IF_MISSING to false, as it does when publishing the libraries. Mismatches still fail the build.
ARG TRUSTED_CHECKSUMS_FAIL_IF_MISSING=true
COPY . .
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -q package -P image -pl :identity-provider-backoffice -am -Dmaven.test.skip=true \
      -Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=${TRUSTED_CHECKSUMS_FAIL_IF_MISSING}

# NATIVE_IMAGE_OPTS passes extra options to native-image. The checks of pull requests set it to -Ob (quick build mode),
# which builds faster but optimizes less, as they only check that the image runs. A release doesn't.
ARG NATIVE_IMAGE_OPTS=

# --static-nolibc links everything but glibc statically, which works on both amd64 and arm64 (fully static musl
# builds are only available for amd64). glibc and the dynamic loader are therefore copied into the image below.
# Native executables run their shutdown hooks on SIGTERM, also when running as PID 1.
RUN mkdir -p /rootfs \
 && native-image \
      ${NATIVE_IMAGE_OPTS} \
      --static-nolibc \
      -march=compatibility \
      -o /rootfs/identity-provider-backoffice \
      -jar modules/apps/identity-provider/backoffice/target/identity-provider-backoffice.jar \
 && ldd /rootfs/identity-provider-backoffice | grep -o '/[^ ]*' | xargs -I{} cp --parents -L {} /rootfs \
 && mkdir -m 1777 /rootfs/tmp

FROM scratch
COPY --from=build /rootfs /
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/identity-provider-backoffice"]
