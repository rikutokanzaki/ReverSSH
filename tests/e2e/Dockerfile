FROM rust:1.100-slim-bookworm

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src
COPY tests/e2e.rs ./tests/e2e.rs

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && if getent group 1000 >/dev/null; then \
        reverssh_group="$(getent group 1000 | cut -d: -f1)"; \
    else \
        groupadd --system --gid 1000 reverssh; \
        reverssh_group=reverssh; \
    fi \
    && useradd --system --uid 1000 --gid "$reverssh_group" --create-home --home-dir /home/reverssh \
        --shell /usr/sbin/nologin reverssh \
    && mkdir -p /tmp/cargo \
    && chown -R 1000:1000 /build /home/reverssh /tmp/cargo

ENV CARGO_HOME=/tmp/cargo
USER reverssh:1000

ENTRYPOINT ["cargo", "test", "--locked", "--test", "e2e", "--", "--nocapture"]
