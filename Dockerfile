# Build binary statically using Go alpine
FROM golang:alpine AS builder

WORKDIR /app

# Cache Go modules
COPY go.mod go.sum ./
RUN go mod download

# Copy source code and build static binary
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app/smuggler .

# Minimal runtime image with CA certificates for HTTPS probing
FROM alpine:latest

LABEL org.opencontainers.image.source="https://github.com/R0X4R/smuggler"
LABEL org.opencontainers.image.description="HTTP request smuggling detector and lab toolkit"
LABEL org.opencontainers.image.licenses="MIT"

RUN apk --no-cache add ca-certificates

COPY --from=builder /app/smuggler /usr/local/bin/smuggler

ENTRYPOINT ["smuggler"]
