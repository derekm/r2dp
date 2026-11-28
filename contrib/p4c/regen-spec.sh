#!/bin/sh
# Regenerate p4/r2dp.out (the DPDK SWX spec) from p4/r2dp.p4 with the
# pinned p4c-dpdk that contrib/p4c/build-p4c.sh builds.
#
#   contrib/p4c/regen-spec.sh [--check] [P4C_PREFIX]
#
# P4C_PREFIX defaults to $P4C_PREFIX, then ./p4c-dpdk.  Without --check the
# spec and p4/r2dp.out.provenance are rewritten; with --check nothing is
# written and the exit status is 1 if the committed spec or its provenance
# is not exactly what the pinned compiler produces from the committed
# source.
set -eu
check=0
if [ "${1:-}" = --check ]; then check=1; shift; fi
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PREFIX=${1:-${P4C_PREFIX:-$ROOT/p4c-dpdk}}
P4C=$PREFIX/bin/p4c-dpdk
want=$(sed -n 's/^P4C_COMMIT=//p' "$ROOT/contrib/p4c/build-p4c.sh")
tag=$(sed -n 's/^P4C_TAG=//p' "$ROOT/contrib/p4c/build-p4c.sh")
if [ ! -x "$P4C" ]; then
	echo "regen-spec: no $P4C (run contrib/p4c/build-p4c.sh $PREFIX)" >&2
	exit 2
fi
if [ "$(cat "$PREFIX/P4C_COMMIT" 2>/dev/null)" != "$want" ]; then
	echo "regen-spec: $PREFIX is not p4c $tag ($want); rebuild it" >&2
	exit 2
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# Compile from the repo root with a relative source path so nothing
# host-specific can reach the output.
(cd "$ROOT" && P4C_16_INCLUDE_PATH=$PREFIX/share/p4c/p4include \
	"$P4C" --arch pna p4/r2dp.p4 -o "$T/r2dp.out")
src=$(sha256sum "$ROOT/p4/r2dp.p4" | cut -d' ' -f1)
out=$(sha256sum "$T/r2dp.out" | cut -d' ' -f1)
cat >"$T/prov" <<P
# p4/r2dp.out is generated: contrib/p4c/regen-spec.sh (do not edit by hand)
compiler: p4c-dpdk --arch pna (p4c $tag, commit $want)
source: p4/r2dp.p4 sha256 $src
spec: p4/r2dp.out sha256 $out
P
if [ $check = 1 ]; then
	rc=0
	if ! cmp -s "$T/r2dp.out" "$ROOT/p4/r2dp.out"; then
		echo "regen-spec: p4/r2dp.out is stale; diff (committed -> regenerated):" >&2
		diff -u "$ROOT/p4/r2dp.out" "$T/r2dp.out" >&2 || true
		rc=1
	fi
	if ! cmp -s "$T/prov" "$ROOT/p4/r2dp.out.provenance"; then
		echo "regen-spec: p4/r2dp.out.provenance is stale" >&2
		diff -u "$ROOT/p4/r2dp.out.provenance" "$T/prov" >&2 || true
		rc=1
	fi
	[ $rc = 0 ] && echo "regen-spec: p4/r2dp.out matches p4c $tag output"
	exit $rc
fi
cp "$T/r2dp.out" "$ROOT/p4/r2dp.out"
cp "$T/prov" "$ROOT/p4/r2dp.out.provenance"
echo "regen-spec: wrote p4/r2dp.out (sha256 $out)"
