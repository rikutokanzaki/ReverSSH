FROM rust:1.100-slim-bookworm AS builder

WORKDIR /build

RUN apt-get update && \
  apt-get install -y --no-install-recommends pkg-config libssl-dev && \
  apt-get upgrade -y && \
  rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* rust-toolchain.toml ./
COPY src ./src

RUN cargo build --locked --release

FROM ubuntu:24.04

RUN apt-get update && \
  apt-get install -y --no-install-recommends ca-certificates libssl3 && \
  apt-get upgrade -y && \
  rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/target/release/reverssh /app/
COPY config /config

RUN if getent group 1000 >/dev/null; then \
    reverssh_group="$(getent group 1000 | cut -d: -f1)"; \
  else \
    groupadd --system --gid 1000 reverssh; \
    reverssh_group=reverssh; \
  fi && \
  useradd --system --uid 1000 --gid "$reverssh_group" --create-home --home-dir /home/reverssh \
    --shell /usr/sbin/nologin reverssh && \
  mkdir -p /app/logs /certs /config/authorized_keys /var/log/reverssh && \
  chmod +x /app/reverssh && \
  chown -R 1000:1000 /app /certs /config /var/log/reverssh /home/reverssh

USER reverssh:1000

EXPOSE 2222

CMD ["/app/reverssh"]
