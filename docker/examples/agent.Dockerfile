# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# check=error=true

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS agent-build
ARG TARGETOS
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src/agent
COPY --link agent/go.mod agent/go.sum ./
RUN --mount=type=cache,id=aegrail-go-mod,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY --link agent/ ./
RUN --mount=type=cache,id=aegrail-go-mod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=aegrail-agent-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/aegrail-agent ./cmd/agent

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
WORKDIR /app
COPY --link --from=agent-build /out/aegrail-agent /usr/local/bin/aegrail-agent

ENV AEGRAIL_CONFIG=/etc/aegrail/agent.yaml
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegrail-agent"]
CMD ["run", "--config", "/etc/aegrail/agent.yaml"]
