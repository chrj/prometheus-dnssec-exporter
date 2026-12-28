# The base images are pinned by digest, so that each build uses the same
# images. Dependabot updates the digests.
#
# The build stage runs on the platform of the build host and cross-compiles
# for the target platform. This needs no emulation of the target.
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
# GOARM takes the number of the arm variant, for example 7 for linux/arm/v7.
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
    -o /out/prometheus-dnssec-exporter .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/prometheus-dnssec-exporter /usr/local/bin/prometheus-dnssec-exporter
EXPOSE 9204
USER 65532
ENTRYPOINT ["/usr/local/bin/prometheus-dnssec-exporter"]
