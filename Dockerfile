ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown

FROM golang:1.26.12@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/

ARG VERSION
ARG COMMIT
ARG DATE
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
    -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Version=${VERSION} \
    -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Commit=${COMMIT} \
    -X github.com/ianlintner/go-oauth2-server/internal/buildinfo.Date=${DATE}" \
    -o /out/oauth2-server ./cmd/oauth2-server

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION
ARG COMMIT
LABEL org.opencontainers.image.source="https://github.com/ianlintner/go-oauth2-server" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/oauth2-server /usr/local/bin/oauth2-server
USER 65532:65532
ENV OAUTH2_ADDR=0.0.0.0:8080
ENV OAUTH2_ENVIRONMENT=production
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/oauth2-server"]
CMD []
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/usr/local/bin/oauth2-server","healthcheck"]
