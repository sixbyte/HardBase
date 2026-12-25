# syntax=docker/dockerfile:1.7
# Cache / KVS example: only the Redis server on the minimal OS (base-glibc).
# Named contexts: base = base-glibc image, tools = os/tools
ARG REDIS_IMAGE=redis:8-trixie

FROM ${REDIS_IMAGE} AS build
# Take the latest Debian (and upstream apt) fixes on every build, even when the official image lags behind.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the official image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && rm -rf /var/lib/apt/lists/*; fi
COPY --from=tools collect.sh /usr/local/bin/collect.sh
COPY --from=tools record-component.sh /usr/local/bin/record-component.sh
COPY --from=tools collect-licenses.sh /usr/local/bin/collect-licenses.sh
# The official image has no license files, so they come from the Redis source (see licenses/README.md)
COPY licenses/ /licenses/
RUN collect.sh /rootfs /usr/local/bin/redis-server \
 && collect-licenses.sh /rootfs redis /licenses /licenses/REDISCONTRIBUTIONS.txt \
 && record-component.sh /rootfs redis "$(redis-server --version)" \
 && mkdir -p /rootfs/data /rootfs/etc/redis \
 && chown 999:999 /rootfs/data && chmod 700 /rootfs/data \
 && printf 'root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\nredis:x:999:999:redis:/data:/sbin/nologin\n' > /rootfs/etc/passwd \
 && printf 'root:x:0:\nnobody:x:65534:\nredis:x:999:\n' > /rootfs/etc/group
COPY redis.conf /rootfs/etc/redis/redis.conf

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${REDIS_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# Allowed executables come from policy.yaml (anything else fails the build)
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

FROM runtime
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
# Read by `sentinel status`: set only after harden-check.sh passed
LABEL io.hardbase.hardened="passed"
USER 999:999
EXPOSE 6379
ENTRYPOINT ["/usr/local/bin/redis-server", "/etc/redis/redis.conf"]
