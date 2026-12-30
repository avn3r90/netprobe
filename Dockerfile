# -------------------------------------------------------------------
# Stage 1: Build static Go binary from source (Latest Go on Alpine)
# -------------------------------------------------------------------
FROM golang:alpine AS builder

WORKDIR /src

RUN apk update && apk upgrade --no-cache && apk add --no-cache git ca-certificates

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source and compile 100% static binary (pure-Go SQLite via modernc.org/sqlite)
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /bin/netprobe ./cmd/netprobe

# -------------------------------------------------------------------
# Stage 2: Minimal Alpine Linux runtime (Latest Alpine release)
# -------------------------------------------------------------------
FROM alpine:latest

# Install latest security patches and networking diagnostic tools:
# - mtr & traceroute for hop-by-hop latency and packet loss diagnosis
# - iputils for ICMP ping
# - ca-certificates for secure HTTPS/TLS checks
# - tzdata for proper timezone support
RUN apk update && apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata mtr iputils traceroute curl

WORKDIR /app

# Copy compiled static binary from builder
COPY --from=builder /bin/netprobe /app/netprobe
RUN mkdir -p /data

# Default environment variables
ENV PORT=44555 \
    DATA_DIR=/data \
    GOMEMLIMIT=512MiB \
    GOGC=50 \
    ROUTER_IP="" \
    PING_INTERVAL_SEC=180 \
    DNS_INTERVAL_SEC=180 \
    HTTP_INTERVAL_SEC=180 \
    SPEEDTEST_INTERVAL_MIN=10 \
    AUTO_MTR_ON_LOSS=true \
    TZ=Europe/Warsaw

EXPOSE 44555

VOLUME ["/data"]

# Docker Healthcheck verifying web server and database health (exec form avoids spawning sh)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:44555/api/health"]

ENTRYPOINT ["/app/netprobe"]
