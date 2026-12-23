# AccuKnox DAST scanner image: the engine and its checks. The CLI brings the scan logic itself, so this image only needs a
# rebuild for new checks or OS fixes. It copies no files, so it builds without a context:
#   docker build -t <registry>/accuknox-dast:1.0.0 - < docker/dast.Dockerfile
#
# 2.17.0 stable, pinned by digest (amd64 and arm64). The weekly build breaks the browser SSO login of API scans: re-test
# that scan before changing this base.
FROM ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af

LABEL maintainer="AccuKnox" \
      org.opencontainers.image.title="AccuKnox DAST scanner" \
      org.opencontainers.image.vendor="AccuKnox"

USER root
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
# The insights add-on stops long scans or breaks their report.
RUN rm -f /zap/plugin/insights-*.zap \
    && mkdir -p /zap/wrk \
    && chown zap:zap /zap/wrk
USER zap

# The engine does not exit after installing add-ons: wait for the files, then stop it. The build fails if one is missing or
# truncated, or if the CLI's scan logic could not run here.
RUN names="ascanrulesBeta ascanrulesAlpha pscanrulesBeta pscanrulesAlpha sqliplugin oast jwt accessControl fileupload soap openapi domxss retire wappalyzer"; \
    install=""; for n in $names; do install="$install -addoninstall $n"; done; \
    missing() { for n in $names; do ls /zap/plugin/$n-*.zap /home/zap/.ZAP*/plugin/$n-*.zap 2>/dev/null | grep -q . || echo "$n"; done; }; \
    zap.sh -Xmx2g -cmd -silent $install & \
    pid=$!; \
    for _ in $(seq 1 180); do sleep 5; [ -z "$(missing)" ] && break; done; \
    sleep 30; kill "$pid" 2>/dev/null || true; \
    if [ -n "$(missing)" ]; then echo "Missing add-ons: $(missing)"; exit 1; fi; \
    rm -f /home/zap/.ZAP*/plugin/insights-*.zap; \
    for f in /zap/plugin/*.zap /home/zap/.ZAP*/plugin/*.zap; do \
        [ ! -e "$f" ] || python3 -m zipfile -t "$f" > /dev/null || { echo "Damaged add-on: $f"; exit 1; }; \
    done; \
    ls /zap/plugin/scanpolicies-*.zap /zap/plugin/authhelper-*.zap \
    && python3 -c "import requests, yaml"

# The inherited check expects a running service; a scan is a single command.
HEALTHCHECK NONE
