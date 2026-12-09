FROM rust:1.100-slim-bookworm AS builder

WORKDIR /build

RUN apt-get update && \
  apt-get upgrade -y && \
  apt-get install -y --no-install-recommends pkg-config libssl-dev && \
  rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* rust-toolchain.toml ./
COPY src ./src

RUN cargo build --locked --release

FROM ubuntu:25.10

ARG REVERSSH_UID=999
ARG REVERSSH_GID=999

RUN apt-get update && \
  apt-get install -y --no-install-recommends ca-certificates libssl3 && \
  apt-get upgrade -y && \
  rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/target/release/reverssh /app/
COPY config /config

RUN mkdir -p /app/logs /certs /config/authorized_keys /var/log/reverssh /home/reverssh && \
  chmod +x /app/reverssh && \
  chown -R ${REVERSSH_UID}:${REVERSSH_GID} /app /certs /config /var/log/reverssh /home/reverssh

USER ${REVERSSH_UID}:${REVERSSH_GID}

EXPOSE 2222

CMD ["/app/reverssh"]
