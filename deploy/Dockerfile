# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/kekkai ./cmd/kekkai

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/kekkai /usr/local/bin/kekkai

EXPOSE 80 443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/kekkai"]
CMD ["serve", "-config", "/etc/kekkai/config.yaml"]
