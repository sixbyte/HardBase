# syntax=docker/dockerfile:1.7
# Web server / reverse proxy example: moves only what nginx needs at runtime from the official image onto the minimal OS.
# Named contexts: base = base-glibc image, tools = os/tools
# `stable` follows the current stable branch. A fixed branch (1.29) stops getting fixes when the next one starts.
ARG NGINX_IMAGE=nginx:stable-trixie

# 1) build: a regular image with a shell and apt. Install anything you need here
FROM ${NGINX_IMAGE} AS build
# Take the latest Debian (and upstream apt) fixes on every build, even when the official image lags behind.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the official image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && rm -rf /var/lib/apt/lists/*; fi
COPY --from=tools collect.sh /usr/local/bin/collect.sh
COPY --from=tools record-component.sh /usr/local/bin/record-component.sh
RUN collect.sh /rootfs /usr/sbin/nginx /etc/nginx/mime.types \
 && record-component.sh /rootfs nginx "$(nginx -v 2>&1)"
COPY nginx.conf /rootfs/etc/nginx/nginx.conf
COPY static/ /rootfs/usr/share/nginx/html/

# 2) runtime: the minimal OS plus the collected files only
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) hardening check: the build fails if the image breaks the rules
FROM ${NGINX_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# Allowed executables come from policy.yaml (anything else fails the build)
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

# 4) final image
FROM runtime
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
# Read by `sentinel status`: set only after harden-check.sh passed
LABEL io.hardbase.hardened="passed"
USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/sbin/nginx", "-e", "stderr", "-g", "daemon off;"]
