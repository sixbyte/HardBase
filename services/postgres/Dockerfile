# syntax=docker/dockerfile:1.7
# Database example: a distroless image with only the PostgreSQL server on the minimal OS (base-glibc).
# There is no shell, so initdb does not run in this image (see db-init in compose.yaml).
# JIT (LLVM) is left out because of its large dependencies (runs with jit=off).
# Named contexts: base = base-glibc image, tools = os/tools
ARG PG_MAJOR=17
ARG PG_IMAGE=postgres:${PG_MAJOR}-trixie

FROM ${PG_IMAGE} AS build
ARG PG_MAJOR
COPY --from=tools collect.sh /usr/local/bin/collect.sh
COPY prepare.sh /usr/local/bin/prepare.sh
RUN prepare.sh /rootfs ${PG_MAJOR}

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${PG_IMAGE} AS check
ARG PG_MAJOR
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /usr/lib/postgresql/${PG_MAJOR}/bin/postgres /usr/lib/postgresql/${PG_MAJOR}/bin/pg_isready > /hardened.txt

FROM runtime
ARG PG_MAJOR
COPY --from=check /hardened.txt /etc/secureos/hardened
# Read by `sentinel status`; keep the list in sync with harden-check.sh above
LABEL io.secureos.hardened="passed" \
      io.secureos.allowed-executables="/usr/lib/postgresql/${PG_MAJOR}/bin/postgres,/usr/lib/postgresql/${PG_MAJOR}/bin/pg_isready"
ENV PATH=/usr/lib/postgresql/${PG_MAJOR}/bin PGDATA=/var/lib/postgresql/data
USER 999:999
EXPOSE 5432
STOPSIGNAL SIGINT
HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
ENTRYPOINT ["postgres"]
CMD ["-c", "listen_addresses=*", "-c", "unix_socket_directories=", "-c", "jit=off"]
