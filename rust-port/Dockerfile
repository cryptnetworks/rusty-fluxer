# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM docker.io/library/rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS source
ARG CARGO_BUILD_JOBS=2
WORKDIR /src
COPY rust-toolchain.toml ./
COPY fluxer_api/src/api/openapi/openapi.json ./fluxer_api/src/api/openapi/
COPY fluxer_gateway/rust ./fluxer_gateway/rust
COPY fluxer_media_proxy/src/thumbhash.rs ./fluxer_media_proxy/src/
COPY packages/markdown_parser/rust ./packages/markdown_parser/rust
COPY packages/schema/proto/fluxer/user/preferences/v1 ./packages/schema/proto/fluxer/user/preferences/v1
COPY rust-port/Cargo.toml rust-port/Cargo.lock rust-port/build.rs ./rust-port/
COPY rust-port/src ./rust-port/src
COPY rust-port/migrations ./rust-port/migrations

FROM source AS test
COPY rust-port/tests ./rust-port/tests
# Keep independent timed Gateway workflows from contending for the shared password worker.
RUN rustup component add clippy \
    && cargo clippy --locked --manifest-path rust-port/Cargo.toml --all-targets -- -D warnings \
    && cargo test --locked --manifest-path rust-port/Cargo.toml -- --test-threads=1

FROM source AS build
RUN cargo install cargo-auditable --version '=0.7.8' --locked \
    && cargo auditable build --locked --release --manifest-path rust-port/Cargo.toml

FROM docker.io/library/alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime
ARG OCI_REVISION=""
LABEL org.opencontainers.image.title="Rusty Fluxer" \
      org.opencontainers.image.description="Incomplete Rust port of Fluxer for compatibility testing" \
      org.opencontainers.image.source="https://github.com/cryptnetworks/rusty-fluxer" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.revision="${OCI_REVISION}"
RUN mkdir -p /etc/rusty-fluxer /usr/share/licenses/rusty-fluxer
RUN mkdir -p /var/lib/rusty-operator /var/lib/rusty-fluxer-attachments \
    && chown 65532:65532 /var/lib/rusty-operator /var/lib/rusty-fluxer-attachments \
    && chmod 0700 /var/lib/rusty-operator /var/lib/rusty-fluxer-attachments
COPY --from=build --chmod=0555 /src/rust-port/target/release/fluxer-rust-port /usr/local/bin/rusty-fluxer
COPY --chmod=0444 rust-port/preview-discovery.json /etc/rusty-fluxer/discovery.json
COPY --chmod=0444 LICENSE /usr/share/licenses/rusty-fluxer/LICENSE
COPY --chmod=0444 rust-port/src/reactions/emoji-regex-LICENSE-MIT.txt /usr/share/licenses/rusty-fluxer/emoji-regex-LICENSE-MIT.txt
ENV FLUXER_DISCOVERY_FILE=/etc/rusty-fluxer/discovery.json \
    FLUXER_RUST_LISTEN=0.0.0.0:8088
USER 65532:65532
EXPOSE 8088/tcp
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
    CMD ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088/.well-known/fluxer"]
ENTRYPOINT ["/usr/local/bin/rusty-fluxer"]
