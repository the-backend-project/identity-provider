# Builds the backoffice of the identity provider as a native executable from the jars that Maven built, and packages it in an
# image from scratch. Build the jars first, as Maven gets the backend libraries from GitHub Packages with your token
# (see the README), then the image from the repository root:
#
#   mvn package -DskipTests
#   docker build -f backoffice/Dockerfile -t identity-provider-backoffice .
#
# compose.yaml builds it with the image of the other process.

# GraalVM Community 25 (multi-arch index digest), the Java version the libraries target.
FROM ghcr.io/graalvm/native-image-community:25i5-25.0.5.0.3-ol10@sha256:2800b5bd11cbb9bf11c92591d05ea37d9a735522bdc0e86827302d998843ad79 AS build

WORKDIR /src
COPY backoffice/target/identity-provider-backoffice.jar backoffice/target/
COPY backoffice/target/lib backoffice/target/lib

# NATIVE_IMAGE_OPTS passes extra options to native-image. The build of pull requests sets it to -Ob (quick build mode),
# which builds faster but optimizes less, as it only checks that the images run. A release doesn't.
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
      -jar backoffice/target/identity-provider-backoffice.jar \
 && ldd /rootfs/identity-provider-backoffice | grep -o '/[^ ]*' | xargs -I{} cp --parents -L {} /rootfs \
 && mkdir -m 1777 /rootfs/tmp

FROM scratch
COPY --from=build /rootfs /
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/identity-provider-backoffice"]
