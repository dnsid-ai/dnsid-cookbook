# SPIRE server, unchanged upstream binary. Pre-creates the data and admin-socket directories owned by the
# non-root runtime user (1000) so new named volumes inherit that ownership.
# Base images are pinned by tag and registry index digest; refresh with
#   docker buildx imagetools inspect <image:tag>
FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS dirs
RUN mkdir -p /out/opt/spire/data/server /out/run/spire/server && chown -R 1000:1000 /out
FROM ghcr.io/spiffe/spire-server:1.16.1@sha256:8b10b89e4bde50ffb6ea9c0881e0a9de43d44cbfab597ef438c864801a2bafff
COPY --from=dirs --chown=1000:1000 /out/ /
USER 1000:1000
