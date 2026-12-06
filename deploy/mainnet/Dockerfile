# Boltchain mainnet node image. Build context: repository root.
FROM rust:1.95-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang libclang-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ARG BOLT_COMMIT=
ENV BOLT_COMMIT=${BOLT_COMMIT} CARGO_INCREMENTAL=0
RUN cargo build --release --locked -p boltchain && strip target/release/boltchain

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/boltchain /usr/local/bin/boltchain
COPY genesis /opt/boltchain/genesis
COPY deploy/mainnet/entrypoint.sh /usr/local/bin/boltchain-entrypoint
RUN chmod 755 /usr/local/bin/boltchain-entrypoint && boltchain genesis inspect /opt/boltchain/genesis/mainnet.json
VOLUME /data
EXPOSE 8017/tcp 8017/udp 8080 8545 9017
HEALTHCHECK --interval=60s --timeout=5s --start-period=180s CMD curl -fs http://127.0.0.1:9017/health || exit 1
ENTRYPOINT ["boltchain-entrypoint"]
