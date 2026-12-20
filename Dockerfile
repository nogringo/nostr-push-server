# syntax=docker/dockerfile:1

# The Alpine toolchain targets musl and links statically by default.
FROM rust:1.98-alpine AS build
RUN apk add --no-cache build-base cmake
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && mkdir -p /out/keys \
    && cp target/release/nostr-push-server /out/

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/nostr-push-server /usr/local/bin/nostr-push-server
COPY deploy/docker.toml /etc/nostr-push-server/config.toml
# Owned by the nonroot user, so a named volume mounted here starts writable.
COPY --from=build --chown=65532:65532 /out/keys /keys
VOLUME ["/keys"]
EXPOSE 7788
ENTRYPOINT ["/usr/local/bin/nostr-push-server"]
CMD ["run", "--config", "/etc/nostr-push-server/config.toml"]
