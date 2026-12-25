#!/bin/sh
# Compiles the kernel checks. Runs in ubuntu:24.04 (see `make bpf`), so that everyone gets the same bytes.
# Usage: build.sh <output.o>
set -eu
if ! command -v clang-18 >/dev/null || [ ! -e /usr/include/bpf/bpf_helpers.h ]; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends clang-18 llvm-18 libbpf-dev linux-libc-dev >/dev/null
fi
cd "$(dirname "$0")"
clang-18 -g -O2 -target bpf -mcpu=v3 -Wall -Werror "-I/usr/include/$(uname -m)-linux-gnu" "-ffile-prefix-map=$(pwd)=." -fdebug-compilation-dir=. -c enforce.bpf.c -o "$1"
llvm-strip-18 -g "$1"
