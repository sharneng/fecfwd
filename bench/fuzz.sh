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
found=0
for pkg in $(go list ./...); do
	for t in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do
		d=$time
		case $want in
		"") ;;
		release) case " $LONG " in *" $t "*) d=1h ;; esac ;;
		"$t") ;;
		*) continue ;;
		esac
		found=1
		echo "== $t ($pkg) for $d"
		go test -run '^$' -fuzz "^$t\$" -fuzztime "$d" ${FUZZPAR:+-parallel "$FUZZPAR"} "$pkg"
	done
done
if [ "$found" = 0 ]; then
	echo "fuzz.sh: no fuzz target ${want:-in the module}" >&2
	exit 1
fi
