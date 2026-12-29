# The upstream ARM64 manifest is pinned by digest. Build for linux/arm64 only.
ARG XRAY_IMAGE=ghcr.io/xtls/xray-core:26.11.9@sha256:247ca182b0ccd17c0fc053615729ac6e4cdae908a71caac7e6ad01efadcb5b75
ARG HELPER_IMAGE=alpine:3.23
FROM ${XRAY_IMAGE} AS upstream
FROM ${HELPER_IMAGE}
RUN apk add --no-cache ca-certificates curl iproute2 nftables jq python3 sqlite-libs openssl
COPY --from=upstream /usr/local/bin/xray /usr/local/bin/xray
COPY --from=upstream /usr/local/share/xray/ /usr/local/share/xray/
COPY entrypoint.sh /usr/local/bin/xgw-entrypoint
COPY traffic-nft.sh /usr/local/bin/xgw-traffic-setup
COPY geo-manager.py /usr/local/bin/xgw-geo
COPY geo-settings.example.json policy.example.json policy-profiles.example.json router-settings.example.json /usr/local/share/xgw/
COPY compile-policy.py make-config.py policy_model.py router_policy.py subscriptions.py telemetry.py release_check.py /usr/local/share/xgw/
COPY web/ /usr/local/share/xgw/web/
COPY web-panel.py /usr/local/bin/xgw-web
RUN chmod 0755 /usr/local/bin/xgw-entrypoint /usr/local/bin/xgw-traffic-setup /usr/local/bin/xgw-geo /usr/local/bin/xgw-web
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray \
    XGW_MODE=socks \
    XGW_CONFIG=/config/config.json
ENTRYPOINT ["/usr/local/bin/xgw-entrypoint"]
