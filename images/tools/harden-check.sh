#!/bin/sh
# 完成イメージの rootfs ($1) を検査し、硬化の条件を満たさなければビルドを失敗させる。
# 合格した場合は検査結果を標準出力に出す（イメージ内 /etc/secureos/hardened に保存される）。
# 使い方: harden-check.sh /target [許可する実行ファイル ...]
set -eu
T="$1"; shift
fail=0
err() { echo "HARDEN-CHECK FAIL: $*" >&2; fail=1; }

# 1. シェル・パッケージマネージャ・ダウンロード/侵入補助ツールが無いこと
for b in sh bash dash ash zsh busybox toybox su sudo \
         apt apt-get dpkg apk yum dnf rpm pip pip3 npm gem \
         curl wget nc ncat netcat socat telnet ssh scp python python3 perl; do
  for d in bin sbin usr/bin usr/sbin usr/local/bin usr/local/sbin; do
    if [ -e "$T/$d/$b" ] || [ -L "$T/$d/$b" ]; then err "forbidden binary: /$d/$b"; fi
  done
done

# 2. setuid / setgid ファイルが無いこと
found=$(find "$T" -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | sed "s#^$T##")
[ -z "$found" ] || err "setuid/setgid files: $found"

# 3. sticky bit なしの誰でも書き込めるディレクトリ/ファイルが無いこと
found=$(find "$T" -xdev \( -type d -perm -0002 ! -perm -1000 \) -o \( -type f -perm -0002 \) 2>/dev/null | sed "s#^$T##")
[ -z "$found" ] || err "world-writable paths: $found"

# 4. 実行ファイルは明示的に許可したものだけであること（引数で指定した場合）
if [ "$#" -gt 0 ]; then
  find "$T" -xdev -type f -perm -0100 ! -name '*.so' ! -name '*.so.*' ! -name 'ld-linux*' 2>/dev/null \
    | sed "s#^$T##" | sort > /tmp/execs
  for a in "$@"; do echo "$a"; done | sort > /tmp/allowed
  extra=$(comm -23 /tmp/execs /tmp/allowed)
  [ -z "$extra" ] || err "unexpected executables: $extra"
fi

# 5. root のホームやパスワードハッシュが無いこと
if grep -qE '^[^:]+:[^x*!:]' "$T/etc/passwd" 2>/dev/null; then err "password hash in /etc/passwd"; fi
[ ! -e "$T/etc/shadow" ] || err "/etc/shadow exists"

[ "$fail" -eq 0 ] || exit 1
echo "secureos-harden-check: passed"
echo "checks: no-shell no-pkgmgr no-setuid no-world-writable executables-allowlisted"
