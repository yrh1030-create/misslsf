# syntax=docker/dockerfile:1
FROM golang:1.23-bookworm AS builder

WORKDIR /src
COPY pkg/ pkg/
COPY control-plane/ control-plane/

WORKDIR /src/control-plane
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/misslsf-control ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/misslsf-control /misslsf-control
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/misslsf-control"]
