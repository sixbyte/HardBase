# syntax=docker/dockerfile:1.7
# DB サービスの例: PostgreSQL サーバーだけを base-glibc に載せた distroless イメージ。
# シェルが無いため initdb はこのイメージでは行わない（compose/ の db-init を参照）。
# JIT(LLVM) は依存が巨大なので含めない（jit=off で起動する）。
ARG PG_MAJOR=17
ARG PG_IMAGE=postgres:${PG_MAJOR}-trixie
ARG BASE_IMAGE=ghcr.io/OWNER/secureos/base-glibc:latest
FROM ${PG_IMAGE} AS src
ARG PG_MAJOR
COPY collect.sh /usr/local/bin/collect.sh
RUN collect.sh /rootfs ${PG_MAJOR}

FROM ${BASE_IMAGE}
COPY --from=src /rootfs/ /
ENV PATH=/usr/lib/postgresql/17/bin PGDATA=/var/lib/postgresql/data
USER 999:999
EXPOSE 5432
STOPSIGNAL SIGINT
HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
ENTRYPOINT ["postgres"]
CMD ["-c", "listen_addresses=*", "-c", "unix_socket_directories=", "-c", "jit=off"]
