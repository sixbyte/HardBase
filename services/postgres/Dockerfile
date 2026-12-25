# syntax=docker/dockerfile:1.7
# Database example: a distroless image with only the PostgreSQL server on the minimal OS (base-glibc).
# There is no shell, so initdb does not run in this image (see db-init in compose.yaml).
# JIT (LLVM) is left out because of its large dependencies (runs with jit=off).
# Named contexts: base = base-glibc image, tools = os/tools
ARG PG_MAJOR=17
ARG PG_IMAGE=postgres:${PG_MAJOR}-trixie

FROM ${PG_IMAGE} AS build
ARG PG_MAJOR
# Take the latest Debian (and upstream apt) fixes on every build, even when the official image lags behind.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the official image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && rm -rf /var/lib/apt/lists/*; fi
COPY --from=tools collect.sh /usr/local/bin/collect.sh
COPY --from=tools record-component.sh /usr/local/bin/record-component.sh
COPY prepare.sh /usr/local/bin/prepare.sh
RUN prepare.sh /rootfs ${PG_MAJOR}

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${PG_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# Allowed executables come from policy.yaml (anything else fails the build)
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

FROM runtime
ARG PG_MAJOR
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
# Read by `sentinel status`: set only after harden-check.sh passed
LABEL io.hardbase.hardened="passed"
ENV PATH=/usr/lib/postgresql/${PG_MAJOR}/bin PGDATA=/var/lib/postgresql/data
USER 999:999
EXPOSE 5432
STOPSIGNAL SIGINT
HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
ENTRYPOINT ["postgres"]
CMD ["-c", "listen_addresses=*", "-c", "unix_socket_directories=", "-c", "jit=off"]
