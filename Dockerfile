# Build stage — compila el binario estático sin CGO
FROM golang:1.22-alpine AS builder
WORKDIR /build
COPY src/go.mod ./
RUN go mod download
COPY src/ .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o pompom .

# Final stage — Alpine mínimo con iptables
FROM alpine:3.20
RUN apk add --no-cache iptables ipset
WORKDIR /app
COPY --from=builder /build/pompom .
EXPOSE 8080
ENTRYPOINT ["/app/pompom"]
