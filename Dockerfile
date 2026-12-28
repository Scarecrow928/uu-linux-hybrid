FROM docker.io/library/node:24-trixie-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/index.html web/vite.config.ts ./
COPY web/src/ src/
COPY web/public/ public/
RUN npm run build

FROM docker.io/library/rust:1.100-trixie AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc-mingw-w64-i686 libnftables1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock Makefile ./
COPY crates/ crates/
COPY engine/ engine/
COPY --from=web /web/dist /web-dist
ARG UU_BUILD_COMMIT
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    UU_WEB_DIST=/web-dist make build \
    && install -Dm755 target/release/uu-linux-hybrid-controld /stage/usr/local/bin/uu-linux-hybrid-controld \
    && install -Dm755 target/release/uu-linux-hybrid-hostd /stage/usr/local/libexec/uu-linux-hybrid-hostd

FROM docker.io/library/debian:trixie-slim
RUN dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
       7zip ca-certificates curl dnsutils fonts-wine iproute2 libpcap0.8t64:i386 \
       nftables openssl slirp4netns util-linux wine wine32:i386 \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 1000 -g 1000 -m 0700 /var/lib/uu-linux-hybrid
COPY --from=build /stage/ /
COPY compose/compose.*.yaml compose/.env.example compose/config.toml.example /opt/uu-linux-hybrid/
ENV HOME=/var/lib/uu-linux-hybrid UU_CONTAINER_ROOT=/var/lib/uu-linux-hybrid
WORKDIR /
USER 1000:1000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/uu-linux-hybrid-controld"]
