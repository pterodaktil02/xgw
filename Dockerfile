# The upstream ARM64 manifest is pinned by digest. Build for linux/arm64 only.
ARG XRAY_IMAGE=ghcr.io/xtls/xray-core:26.11.9@sha256:247ca182b0ccd17c0fc053615729ac6e4cdae908a71caac7e6ad01efadcb5b75
ARG HELPER_IMAGE=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
ARG GO_IMAGE=golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59
FROM ${XRAY_IMAGE} AS upstream
# Compile on the builder, not under ARM emulation. Index the actual image assets
# with the native builder executable, then copy only ARM64 binary + sidecars.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS geobuild
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
ENV GOTOOLCHAIN=local GOPROXY=off
COPY geodata/ ./
RUN go test ./... && mkdir -p /out && go version > /out/go-version.txt && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/xgw-geodata-host . && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/xgw-geodata .
COPY --from=upstream /usr/local/share/xray/ /assets/
RUN /out/xgw-geodata-host index geoip /assets/geoip.dat /out/geoip.idx && /out/xgw-geodata-host index geosite /assets/geosite.dat /out/geosite.idx
FROM ${HELPER_IMAGE}
LABEL org.opencontainers.image.source="https://github.com/pterodaktil02/xgw" \
      org.opencontainers.image.licenses="LicenseRef-XGW-1.0"
RUN apk add --no-cache ca-certificates curl iproute2 nftables jq python3 sqlite-libs openssl
COPY --from=upstream /usr/local/bin/xray /usr/local/bin/xray
COPY --from=upstream /usr/local/share/xray/ /usr/local/share/xray/
COPY --from=geobuild /out/xgw-geodata /usr/local/bin/xgw-geodata
COPY --from=geobuild /out/geoip.idx /out/geosite.idx /usr/local/share/xray/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/xgw/
COPY licenses/ /usr/local/share/xgw/licenses/
COPY --from=geobuild /usr/local/go/LICENSE /usr/local/share/xgw/licenses/Go-LICENSE.txt
COPY --from=geobuild /usr/local/go/PATENTS /usr/local/share/xgw/licenses/Go-PATENTS.txt
COPY --from=geobuild /out/go-version.txt /usr/local/share/xgw/licenses/
RUN apk info -v > /usr/local/share/xgw/licenses/alpine-packages.txt \
    && sha256sum /usr/local/share/xray/geoip.dat /usr/local/share/xray/geosite.dat > /usr/local/share/xgw/licenses/bundled-geo.sha256

COPY entrypoint.sh /usr/local/bin/xgw-entrypoint
COPY traffic-nft.sh /usr/local/bin/xgw-traffic-setup
COPY geo-manager.py /usr/local/bin/xgw-geo
COPY geo-settings.example.json policy.example.json policy-profiles.example.json router-settings.example.json /usr/local/share/xgw/
COPY compile-policy.py make-config.py policy_model.py router_policy.py subscriptions.py telemetry.py release_check.py geo_browser.py bench-geodata.py /usr/local/share/xgw/
COPY rollback.rsc cleanup.rsc /usr/local/share/xgw/
COPY web/ /usr/local/share/xgw/web/
COPY web-panel.py /usr/local/bin/xgw-web
RUN chmod 0755 /usr/local/bin/xgw-entrypoint /usr/local/bin/xgw-traffic-setup /usr/local/bin/xgw-geo /usr/local/bin/xgw-web
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray \
    XGW_MODE=socks \
    XGW_CONFIG=/config/config.json
ENTRYPOINT ["/usr/local/bin/xgw-entrypoint"]
