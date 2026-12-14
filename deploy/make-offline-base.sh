#!/bin/sh
# Build a minimal base image without any registry access (used because the
# authors' build host could not reach container registries). It contains glibc,
# a POSIX shell, a few core utilities, uv, and the two python-build-standalone
# interpreters used for every reported run (CPython 3.14.6 and 3.15.2).
# Usage: sudo deploy/make-offline-base.sh [image-tag]
set -eu
TAG="${1:-agentcbom-base:offline}"
PYROOT="${UV_PYTHON_INSTALL_DIR:-$HOME/.local/share/uv/python}"
R="$(mktemp -d)"
copy_bin() {
  for b in "$@"; do
    p="/usr/bin/$b"; [ -x "$p" ] || p="$(command -v "$b")"; mkdir -p "$R$(dirname "$p")"; cp -L "$p" "$R$p"
    ldd "$p" 2>/dev/null | awk '/=>/ {print $3} /ld-linux/ {print $1}' | while read -r l; do
      [ -n "$l" ] && [ -e "$l" ] && mkdir -p "$R$(dirname "$l")" && { [ -e "$R$l" ] || cp -L "$l" "$R$l"; } || true
    done
  done
}
mkdir -p "$R"/usr/bin "$R"/usr/local/bin "$R"/lib/x86_64-linux-gnu "$R"/lib64 "$R"/etc "$R"/tmp "$R"/root "$R"/opt/python "$R"/proc "$R"/sys "$R"/dev "$R"/var/tmp
ln -s usr/bin "$R/bin"   # merged-/usr layout, as on the build host
chmod 1777 "$R"/tmp "$R"/var/tmp
copy_bin sh dash env cat ls mkdir cp rm mv sleep grep sed head tail wc sort tee date uname id timeout dirname tr awk mawk
for l in libgcc_s.so.1 libstdc++.so.6 libz.so.1; do
  f="/lib/x86_64-linux-gnu/$l"; [ -e "$f" ] && cp -L "$f" "$R/lib/x86_64-linux-gnu/"
done
cp -L "$(command -v uv)" "$R/usr/local/bin/uv"
ldd "$(command -v uv)" | awk '/=>/ {print $3}' | while read -r l; do [ -e "$R$l" ] || cp -L "$l" "$R$l"; done
for v in cpython-3.14.6-linux-x86_64-gnu cpython-3.15.2-linux-x86_64-gnu; do
  cp -a "$PYROOT/$v" "$R/opt/python/$v"
  find "$PYROOT/$v/bin" "$PYROOT/$v/lib" -type f \( -name 'python3.1*' -o -name '*.so' \) | xargs ldd 2>/dev/null \
    | awk '/=>/ && $3 ~ /^\// {print $3}' | sort -u | while read -r l; do
      mkdir -p "$R$(dirname "$l")"; [ -e "$R$l" ] || cp -L "$l" "$R$l"; done
done
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$R/etc/passwd"
printf 'root:x:0:\n' > "$R/etc/group"
printf 'hosts: files dns\n' > "$R/etc/nsswitch.conf"
touch "$R/etc/hosts" "$R/etc/resolv.conf"
tar -C "$R" -cf - . | docker import --change 'ENV PATH=/usr/local/bin:/usr/bin:/bin' --change 'WORKDIR /opt/agentcbom' - "$TAG"
rm -rf "$R"
echo "built $TAG"
