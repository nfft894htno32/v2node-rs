# Runtime image built from release binaries.
# The binary is a static musl build, so the image only needs CA certificates.
FROM gcr.io/distroless/static-debian12
ARG TARGETARCH
COPY --chmod=0755 dist/tunnix-node-linux-${TARGETARCH} /usr/local/bin/v2node-rs
COPY dist/geoip.dat /usr/local/share/xray/geoip.dat
COPY dist/geosite.dat /usr/local/share/xray/geosite.dat
ENV TUNNIX_DATA_DIR=/var/lib/tunnix-node
VOLUME ["/etc/tunnix-node", "/var/lib/tunnix-node"]
ENTRYPOINT ["/usr/local/bin/v2node-rs"]
CMD ["server", "-c", "/etc/tunnix-node/config.json"]
