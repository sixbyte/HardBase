# syntax=docker/dockerfile:1.7
# DB の例: PostgreSQL サーバーだけを最小OS(base-glibc)に載せた distroless イメージ。
# シェルが無いため initdb はこのイメージでは行わない（compose.yaml の db-init を参照）。
# JIT(LLVM) は依存が巨大なので含めない（jit=off で起動する）。
# 名前付きコンテキスト: base = base-glibc イメージ, tools = images/tools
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
ENV PATH=/usr/lib/postgresql/${PG_MAJOR}/bin PGDATA=/var/lib/postgresql/data
USER 999:999
EXPOSE 5432
STOPSIGNAL SIGINT
HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD ["pg_isready", "-h", "127.0.0.1", "-q"]
ENTRYPOINT ["postgres"]
CMD ["-c", "listen_addresses=*", "-c", "unix_socket_directories=", "-c", "jit=off"]
