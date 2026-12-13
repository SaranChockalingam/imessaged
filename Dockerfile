# imessaged: build with `docker compose build`, run with `docker compose up -d`.

FROM rust:1-bookworm AS build
# cmake, clang and libclang build the CPU emulator the validation step runs
# on; protoc compiles rustpush's protocol definitions.
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang libclang-dev protobuf-compiler pkg-config git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src

# rustpush at its pinned commit, patched. Its own layer: it changes rarely.
COPY scripts/bootstrap.sh scripts/bootstrap.sh
COPY patches patches
COPY vendor vendor
RUN ./scripts/bootstrap.sh

COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p imessaged

FROM debian:bookworm-slim
# libatomic1: the emulator links it. openssh-client: only for taking
# anisette from a Mac (IMESSAGED_ANISETTE_COMMAND). tini: clean shutdown.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libatomic1 openssh-client tini \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir /data && chmod 700 /data && chown 1000:1000 /data
# The socket lives outside /data: a data directory mounted from macOS cannot
# hold a Unix socket. The socket itself is created owner-only.
RUN mkdir /run/imessaged && chmod 1777 /run/imessaged
COPY --from=build /src/target/release/imessaged /usr/local/bin/imessaged
COPY scripts/mac-hardware-key.js scripts/mac-anisette.js /usr/local/share/imessaged/

USER 1000:1000
ENV IMESSAGED_DATA_DIR=/data \
    IMESSAGED_SOCKET=/run/imessaged/imessaged.sock \
    IMESSAGED_HTTP_ADDR=0.0.0.0:8787 \
    HOME=/data
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["imessaged", "status", "--json"]
ENTRYPOINT ["tini", "--", "imessaged"]
CMD ["serve"]
