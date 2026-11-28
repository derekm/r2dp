#!/usr/bin/env bash
# Commit identity/timestamp guard (COMMITS H1/H2): every commit in RANGE
# must be authored AND committed as the canonical identity, and its
# committer date must not precede any parent's.  History before the range
# is never rewritten; .mailmap only fixes how older commits display.
#   identity-guard.sh [RANGE]   default: HEAD^! (the tip only)
# R2DP_IDENTITY overrides the expected "Name <email>".
set -u
want="${R2DP_IDENTITY:-Derek Moore <derek.p.moore@gmail.com>}"
range="${1:-HEAD^!}"
fail=0
echo "== identity guard: $range =="
while IFS='|' read -r h an cn ct parents; do
	[ -n "$h" ] || continue
	if [ "$an" != "$want" ] || [ "$cn" != "$want" ]; then
		echo "  FAIL $h author '$an' committer '$cn' (want '$want')"; fail=1
	fi
	for p in $parents; do
		pt=$(git log -1 --format=%ct "$p")
		if [ "$ct" -lt "$pt" ]; then
			echo "  FAIL $h committer date precedes parent $p"; fail=1
		fi
	done
done < <(git log --no-mailmap --format='%h|%an <%ae>|%cn <%ce>|%ct|%p' $range)
[ "$fail" = 0 ] && echo "== OK ==" || { echo "== FAIL =="; exit 1; }
