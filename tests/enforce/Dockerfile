# syntax=docker/dockerfile:1.7
# Test image for the enforcer (tests/enforce/run.sh). Never published.
ARG GO_IMAGE=golang:1.27-trixie

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /rootfs/app/probe . && cp /rootfs/app/probe /rootfs/app/extra \
 && mkdir -p /rootfs/data && chown 65532:65532 /rootfs/data

FROM base
COPY --from=build /rootfs/ /
# As in every HardBase image; on Kubernetes the enforcer recognises a new container by it
ARG POLICY=block
COPY policies/${POLICY}/policy.yaml /etc/hardbase/policy.yaml
USER 65532:65532
ENTRYPOINT ["/app/probe"]
