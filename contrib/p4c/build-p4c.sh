#!/bin/sh
# Build the pinned p4c DPDK backend (p4c-dpdk) that generates p4/r2dp.out.
#
#   contrib/p4c/build-p4c.sh [PREFIX]        (default PREFIX: ./p4c-dpdk)
#
# Installs PREFIX/bin/p4c-dpdk and PREFIX/share/p4c/p4include.  Only the
# DPDK backend is built (no bmv2/ebpf/ubpf/p4tc/tests).  Debian/Ubuntu
# build dependencies:
#   cmake g++ bison flex libfl-dev libgmp-dev libboost-dev
#   libboost-graph-dev libboost-iostreams-dev pkg-config python3 git
# protobuf and abseil are fetched and pinned by p4c's own CMake.
set -eu

P4C_TAG=v1.2.5.19
P4C_COMMIT=4928d8b3fd82dff723a2ad53383e9f252ca80d40

PREFIX=${1:-$PWD/p4c-dpdk}
case $PREFIX in /*) ;; *) PREFIX=$PWD/$PREFIX ;; esac
WORK=${P4C_WORK:-$PREFIX.src}
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}

if [ -x "$PREFIX/bin/p4c-dpdk" ] && [ "$(cat "$PREFIX/P4C_COMMIT" 2>/dev/null)" = "$P4C_COMMIT" ]; then
	echo "p4c-dpdk $P4C_TAG already installed at $PREFIX"
	exit 0
fi

if [ ! -d "$WORK/.git" ]; then
	rm -rf "$WORK"
	git clone --quiet --depth 1 --branch "$P4C_TAG" --recurse-submodules \
		--shallow-submodules https://github.com/p4lang/p4c.git "$WORK"
fi
got=$(git -C "$WORK" rev-parse HEAD)
if [ "$got" != "$P4C_COMMIT" ]; then
	echo "build-p4c: $P4C_TAG resolved to $got, expected $P4C_COMMIT" >&2
	exit 1
fi

cmake -S "$WORK" -B "$WORK/build" -DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX="$PREFIX" \
	-DENABLE_BMV2=OFF -DENABLE_EBPF=OFF -DENABLE_UBPF=OFF \
	-DENABLE_DPDK=ON -DENABLE_P4TC=OFF -DENABLE_P4FMT=OFF \
	-DENABLE_P4TEST=OFF -DENABLE_P4C_GRAPHS=OFF -DENABLE_TEST_TOOLS=OFF \
	-DENABLE_GTESTS=OFF -DENABLE_DOCS=OFF -DENABLE_GC=OFF \
	-DENABLE_MULTITHREAD=OFF
cmake --build "$WORK/build" --target p4c-dpdk -j "$JOBS"

mkdir -p "$PREFIX/bin" "$PREFIX/share/p4c"
cp "$WORK/build/backends/dpdk/p4c-dpdk" "$PREFIX/bin/p4c-dpdk"
rm -rf "$PREFIX/share/p4c/p4include"
cp -r "$WORK/p4include" "$PREFIX/share/p4c/p4include"
echo "$P4C_COMMIT" >"$PREFIX/P4C_COMMIT"
echo "installed p4c-dpdk $P4C_TAG ($P4C_COMMIT) to $PREFIX"
