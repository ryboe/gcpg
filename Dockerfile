# syntax=docker/dockerfile:1

FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/gcpg-relay ./cmd/gcpg-relay
COPY internal/relayserver ./internal/relayserver

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v3 \
    go build -trimpath -ldflags="-s -w" -o /out/gcpg-relay ./cmd/gcpg-relay

FROM scratch

COPY --from=builder /out/gcpg-relay /gcpg-relay

ENV GOMEMLIMIT=200MiB

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/gcpg-relay"]
