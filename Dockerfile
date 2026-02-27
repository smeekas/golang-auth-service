# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Copy go mod files and download dependencies
COPY go.mod go.sum ./
RUN go mod download && go mod verify

# Copy source code
COPY . .

# Build a fully static binary
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-s -w -extldflags '-static'" \
    -trimpath \
    -o auth-service .

# Runtime stage — scratch for minimal attack surface
FROM scratch

# Import CA certs and timezone data from builder
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Run as non-root (UID 65534 = nobody)
USER 65534:65534

# Copy binary
COPY --from=builder /app/auth-service /auth-service

# PORT is set by the hosting platform (Render, etc.) or defaults to 9090

ENTRYPOINT ["/auth-service"]
