FROM rust:1.100-slim-bookworm

ARG REVERSSH_UID=999
ARG REVERSSH_GID=999

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src
COPY tests/e2e.rs ./tests/e2e.rs

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /tmp/cargo /home/reverssh \
    && chown -R ${REVERSSH_UID}:${REVERSSH_GID} /build /home/reverssh /tmp/cargo

ENV CARGO_HOME=/tmp/cargo
USER ${REVERSSH_UID}:${REVERSSH_GID}

ENTRYPOINT ["cargo", "test", "--locked", "--test", "e2e", "--", "--nocapture"]
