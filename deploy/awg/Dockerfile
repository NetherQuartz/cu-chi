# syntax=docker/dockerfile:1
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
RUN apk add --no-cache git build-base linux-headers
WORKDIR /src
RUN git init go && cd go && git remote add origin https://github.com/amnezia-vpn/amneziawg-go.git && git fetch --depth 1 origin tag v3.1.20260828 && git checkout --detach v3.1.20260828 && test "$(git rev-parse HEAD)" = b5928efb6ca19f0153958460c3d141f04abc5c2e && go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 . && CGO_ENABLED=0 GOFLAGS=-trimpath make && mkdir -p /out && cp amneziawg-go /out/
RUN git init tools && cd tools && git remote add origin https://github.com/amnezia-vpn/amneziawg-tools.git && git fetch --depth 1 origin ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 && git checkout --detach FETCH_HEAD && make -C src && cp src/wg /out/awg

# wgcf dependencies are patched for GO-2026-6888 and GO-2026-6865.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS warp-build
RUN apk add --no-cache git
WORKDIR /src
RUN git init wgcf && cd wgcf && git remote add origin https://github.com/ViRb3/wgcf.git && git fetch --depth 1 origin de6bba7147dc965a1b8e4de113a709750697ccea && git checkout --detach FETCH_HEAD && test "$(git rev-parse HEAD)" = de6bba7147dc965a1b8e4de113a709750697ccea && go get github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 && go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 . && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /wgcf .

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS base
RUN apk add --no-cache iproute2 iptables curl bind-tools ca-certificates busybox-extras conntrack-tools wireguard-tools-wg=1.0.20250521-r1
LABEL org.opencontainers.image.source="https://github.com/NetherQuartz/cu-chi" \
 org.opencontainers.image.version="awg-3.1.20260828-tools-3.1.20260812"
COPY --from=build /out/ /usr/local/bin/
COPY --from=warp-build /wgcf /usr/local/bin/wgcf
COPY --from=warp-build /src/wgcf/LICENSE /usr/share/licenses/wgcf/LICENSE
COPY deploy/awg/egress.sh /usr/local/bin/cuchi-egress
COPY --from=build /src/go/LICENSE /usr/share/licenses/amneziawg-go/LICENSE
COPY --from=build /src/tools/COPYING /usr/share/licenses/amneziawg-tools/COPYING
COPY deploy/awg/entrypoint.sh /usr/local/bin/cuchi-awg
COPY deploy/awg/uplink-check.sh /usr/local/lib/cuchi-uplink-check.sh
COPY deploy/awg/probe.sh /usr/local/bin/cuchi-probe
ENTRYPOINT ["/usr/local/bin/cuchi-awg"]

FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS gateway-build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/awg/config.go internal/awg/signature.go internal/awg/amnezia-i1-v1.txt ./internal/awg/
COPY internal/gateway/config.go ./internal/gateway/config.go
COPY internal/xray/config.go internal/xray/xhttp.go internal/xray/gateway.go ./internal/xray/
COPY cmd/cuchi-gateway ./cmd/cuchi-gateway
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /cuchi-gateway-config ./cmd/cuchi-gateway

FROM ghcr.io/xtls/xray-core@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab AS gateway-xray

FROM base AS gateway
LABEL org.opencontainers.image.xray.source="https://github.com/XTLS/Xray-core/tree/v26.11.9"
COPY --from=gateway-xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=gateway-xray /usr/share/common-licenses/MPL-2.0 /usr/share/licenses/xray-core/LICENSE
RUN apk add --no-cache wireguard-tools-wg=1.0.20250521-r1
COPY --from=gateway-build /cuchi-gateway-config /usr/local/bin/cuchi-gateway-config
COPY internal/deployer/gateway-health.sh /usr/local/lib/cuchi-gateway-health.sh
COPY deploy/gateway/entrypoint.sh /usr/local/bin/cuchi-gateway
COPY deploy/gateway/healthcheck.sh /usr/local/bin/cuchi-gateway-healthcheck
ENTRYPOINT ["/usr/local/bin/cuchi-gateway"]

# Preserve the original default target for VPS runtime builds.
FROM base AS runtime
