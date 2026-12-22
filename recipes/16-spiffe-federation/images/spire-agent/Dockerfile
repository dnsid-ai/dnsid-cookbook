# SPIRE agent, unchanged upstream binary; runs as non-root 1000 (the upstream image defaults to root).
# Data and Workload API socket directories are pre-created and owned by 1000 so named volumes inherit it.
# Base images are pinned by tag and registry index digest; refresh with
#   docker buildx imagetools inspect <image:tag>
FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS dirs
RUN mkdir -p /out/opt/spire/data/agent /out/run/spire/agent/public && chown -R 1000:1000 /out
FROM ghcr.io/spiffe/spire-agent:1.17.0@sha256:c4d41fa99d607d9dfc9c176fc461bbdf4afc980252a15958bb666ba477ac5221
COPY --from=dirs --chown=1000:1000 /out/ /
USER 1000:1000
