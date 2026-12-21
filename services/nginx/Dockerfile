# syntax=docker/dockerfile:1.7
# Web server / reverse proxy example: moves only what nginx needs at runtime from the official image onto the minimal OS.
# Named contexts: base = base-glibc image, tools = os/tools
ARG NGINX_IMAGE=nginx:1.29-trixie

# 1) build: a regular image with a shell and apt. Install anything you need here
FROM ${NGINX_IMAGE} AS build
COPY --from=tools collect.sh /usr/local/bin/collect.sh
RUN collect.sh /rootfs /usr/sbin/nginx /etc/nginx/mime.types
COPY nginx.conf /rootfs/etc/nginx/nginx.conf
COPY static/ /rootfs/usr/share/nginx/html/

# 2) runtime: the minimal OS plus the collected files only
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) hardening check: the build fails if the image breaks the rules
FROM ${NGINX_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /usr/sbin/nginx > /hardened.txt

# 4) final image
FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
# Read by `sentinel status`; keep the list in sync with harden-check.sh above
LABEL io.secureos.hardened="passed" \
      io.secureos.allowed-executables="/usr/sbin/nginx"
USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/sbin/nginx", "-e", "stderr", "-g", "daemon off;"]
