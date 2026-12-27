# syntax=docker/dockerfile:1

FROM node:22-alpine AS web-builder
RUN corepack enable && corepack prepare pnpm@10 --activate
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM golang:alpine AS go-builder
ENV GOTOOLCHAIN=auto
ENV CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/web/dist/ ./internal/webui/dist/
RUN go build -trimpath -ldflags="-s -w" -o /out/sliprail ./cmd/sliprail

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
  && addgroup -S -g 101 sliprail \
  && adduser -S -u 100 -G sliprail -h /data sliprail \
  && mkdir -p /data/recordings \
  && chmod 0700 /data /data/recordings \
  && chown -R sliprail:sliprail /data

COPY --from=go-builder /out/sliprail /usr/local/bin/sliprail

USER sliprail
WORKDIR /data
EXPOSE 8080 22222

ENV SLIPRAIL_LISTEN_ADDR=:8080
ENV SLIPRAIL_DB_PATH=/data/sliprail.db
ENV SLIPRAIL_RECORDINGS_DIR=/data/recordings

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/sliprail"]
CMD ["serve"]
