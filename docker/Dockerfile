# Runtime image built from release binaries.
# The binary is a static musl build, so the image only needs CA certificates.
FROM gcr.io/distroless/static-debian12
ARG TARGETARCH
COPY --chmod=0755 dist/tunnix-node-linux-${TARGETARCH} /usr/local/bin/v2node-rs
VOLUME ["/etc/v2node-rs", "/var/lib/v2node-rs"]
ENTRYPOINT ["/usr/local/bin/v2node-rs"]
CMD ["server", "-c", "/etc/v2node-rs/config.json"]
