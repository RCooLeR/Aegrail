# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# check=error=true

ARG NPM_VERSION=12.2.3

FROM --platform=$BUILDPLATFORM node:26.13.1-trixie-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc AS dashboard-build
ARG NPM_VERSION
WORKDIR /src/dashboard
RUN --mount=type=cache,id=aegrail-npm,target=/root/.npm,sharing=locked \
    npm install --global "npm@${NPM_VERSION}"
COPY --link dashboard/package.json dashboard/package-lock.json ./
RUN --mount=type=cache,id=aegrail-npm,target=/root/.npm,sharing=locked \
    npm ci --no-audit --no-fund
COPY --link dashboard/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS hub-build
ARG TARGETOS
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src/hub
COPY --link hub/go.mod hub/go.sum ./
RUN --mount=type=cache,id=aegrail-go-mod,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY --link hub/ ./
RUN --mount=type=cache,id=aegrail-go-mod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=aegrail-hub-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/aegrail-hub ./cmd/hub

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
WORKDIR /app
COPY --link --from=hub-build /out/aegrail-hub /usr/local/bin/aegrail-hub
COPY --link --chmod=a=rX --from=hub-build /src/hub/migrations /app/migrations
COPY --link --chmod=a=rX --from=dashboard-build /src/dashboard/dist /app/dashboard

ENV AEGRAIL_HTTP_ADDR=0.0.0.0:8787
ENV AEGRAIL_DATA_DIR=/var/lib/aegrail/hub
ENV AEGRAIL_MIGRATIONS_DIR=/app/migrations
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

EXPOSE 8787
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/aegrail-hub", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/aegrail-hub"]
CMD ["serve", "--dashboard-dir", "/app/dashboard"]
