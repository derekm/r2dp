#!/usr/bin/env bash
# Build racoon2 with the r2dp key-management backend from a clean clone.
#   build-racoon2.sh <racoon2-checkout> <workdir> <libr2dp-prefix>
# Clones the checkout (read only) into <workdir>/racoon2, checks out the
# pinned base from patches/RACOON2_BASE, applies
# patches/racoon2-r2dp-backend.patch and installs into <workdir>/r2inst.
# Any failure exits non-zero: the e2e gate must not pass silently.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:?racoon2 checkout}"; W="${2:?work dir}"; R2DP="${3:?libr2dp prefix}"
PATCH="$ROOT/patches/racoon2-r2dp-backend.patch"
BASE=$(sed -n 's/^BASE=//p' "$ROOT/patches/RACOON2_BASE")
[ -n "$BASE" ] || { echo "error: no BASE in patches/RACOON2_BASE" >&2; exit 1; }
pc=
for f in "$R2DP"/lib/pkgconfig/r2dp.pc "$R2DP"/lib64/pkgconfig/r2dp.pc "$R2DP"/lib/*/pkgconfig/r2dp.pc; do
	[ -f "$f" ] && { pc=$f; break; }
done
[ -n "$pc" ] || { echo "error: no r2dp.pc under $R2DP (meson install libr2dp first)" >&2; exit 1; }
mkdir -p "$W"
rm -rf "$W/racoon2" "$W/r2inst"
git clone -q --no-checkout "$SRC" "$W/racoon2"
git -C "$W/racoon2" -c advice.detachedHead=false checkout -q "$BASE" ||
	{ echo "error: $SRC lacks base $BASE (fetch derekm/racoon2 first)" >&2; exit 1; }
git -C "$W/racoon2" apply --check "$PATCH"
git -C "$W/racoon2" apply "$PATCH"
echo "==> racoon2 $BASE + $(basename "$PATCH")"
cd "$W/racoon2"
autoreconf -fi >"$W/racoon2-autoreconf.log" 2>&1 || { tail -20 "$W/racoon2-autoreconf.log"; exit 1; }
./configure --prefix="$W/r2inst" --with-km-backend=r2dp --with-r2dp="$R2DP" --disable-kinkd \
	--with-systemdsystemunitdir="$W/r2inst/lib/systemd/system" \
	>"$W/racoon2-configure.log" 2>&1 || { tail -30 "$W/racoon2-configure.log"; exit 1; }
make -j"$(nproc)" >"$W/racoon2-make.log" 2>&1 || { tail -30 "$W/racoon2-make.log"; exit 1; }
make install >"$W/racoon2-install.log" 2>&1 || { tail -30 "$W/racoon2-install.log"; exit 1; }
test -x "$W/r2inst/sbin/iked" && test -x "$W/r2inst/sbin/spmd"
echo "==> installed $W/r2inst"
