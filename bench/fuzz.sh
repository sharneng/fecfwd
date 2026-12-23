#!/bin/sh
# Mutation fuzzing of the parsers that take untrusted input (issue #68). Plain go test runs only
# the seeds and saved failures; this script runs go test -fuzz, one target at a time (Go fuzzes
# one target per invocation), before a release.
# Usage (from anywhere in the checkout):
#   bench/fuzz.sh                   every Fuzz target in the module, FUZZTIME each (default 10m)
#   bench/fuzz.sh FuzzDecoder 1h    one target
#   bench/fuzz.sh release           the release run: 1h on each target in LONG, FUZZTIME on the rest
# FUZZPAR: workers per target (default: GOMAXPROCS).
# A failure stops the script. Go saves the input under the package's testdata/fuzz/<Target>/:
# fix the bug in its own PR and commit that file with the fix, so every go test reruns it.
set -eu
cd "$(dirname "$0")/.."
LONG="FuzzDecoder FuzzServerAdmit FuzzTunOpen"
want=${1:-}
time=${2:-${FUZZTIME:-10m}}
# Discover every target before fuzzing any: a package whose tests don't build would otherwise
# look like one with no targets, and the run would pass without it (or fail only after hours).
pkgs=$(go list ./...) || { echo "fuzz.sh: go list failed" >&2; exit 1; }
jobs=""
found=0
for pkg in $pkgs; do
	list=$(go test -list '^Fuzz' "$pkg") || {
		printf '%s\n' "$list" >&2
		echo "fuzz.sh: listing the fuzz targets of $pkg failed" >&2
		exit 1
	}
	for t in $(printf '%s\n' "$list" | grep '^Fuzz' || true); do
		d=$time
		case $want in
		"") ;;
		release) case " $LONG " in *" $t "*) d=1h ;; esac ;;
		"$t") ;;
		*) continue ;;
		esac
		found=1
		jobs="$jobs $pkg|$t|$d"
	done
done
if [ "$found" = 0 ]; then
	echo "fuzz.sh: no fuzz target ${want:-in the module}" >&2
	exit 1
fi
for j in $jobs; do
	pkg=${j%%|*} rest=${j#*|}
	t=${rest%%|*} d=${rest#*|}
	echo "== $t ($pkg) for $d"
	go test -run '^$' -fuzz "^$t\$" -fuzztime "$d" ${FUZZPAR:+-parallel "$FUZZPAR"} "$pkg"
done
