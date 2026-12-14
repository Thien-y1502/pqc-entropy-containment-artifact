FROM golang:1.26-bookworm

WORKDIR /app
COPY go.mod go.sum /app/
RUN go mod download
COPY main.go /app/main.go

RUN set -eux; \
    go list -m github.com/cloudflare/circl; \
    go build -o /app/circl_diag .

ENTRYPOINT ["/app/circl_diag"]
