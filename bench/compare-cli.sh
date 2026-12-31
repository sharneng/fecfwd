#!/bin/sh
# Runs two builds of fecfwd with the same command lines and compares exit code, stdout and stderr
# (issue #92). Usage: bench/compare-cli.sh OLD NEW
# A command line that starts forwarding is stopped after a second. "same" lines must not differ.
# After a "differ" line, "old" and "new" lines give each build's exact stderr, and "oldfile" a file
# that only the old one leaves behind. Both must exit with 1 and print nothing on stdout.
# A "gso" line is a "differ" line where the kernel has no UDP segmentation offload, and a "same"
# line on Linux, which must have it (4.18 or later). There must be no device called t0.
set -u
[ $# = 2 ] || { sed -n 2,4p "$0"; exit 2; }
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
old=$(abs "$1") new=$(abs "$2")
work=$(mktemp -d) || exit 1
trap 'rm -r "$work"' EXIT
# keys: X25519 private 0x01.. and 0x02.., and their public keys
key() { i=0; while [ $i -lt 32 ]; do printf "\\$1"; i=$((i + 1)); done; }
hex() { for b in $(echo "$1" | sed 's/../& /g'); do printf "\\$(printf %o 0x$b)"; done; }
mkdir "$work/keys"
key 1 >"$work/keys/c.private"; key 2 >"$work/keys/s.private"; key 11 >"$work/keys/psk"
hex a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209 >"$work/keys/c.public"
hex ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59 >"$work/keys/s.public"
echo secret >"$work/keys/kfile"

one() { # DIR BINARY ARGS: run in a fresh directory, as ./fecfwd
	mkdir -p "$1" && cd "$1" || exit 1
	cp "$work"/keys/* . && ln -s "$2" fecfwd && echo mine >taken
	# shellcheck disable=SC2086
	./fecfwd $3 >out 2>err &
	p=$!
	i=0; while [ $i -lt 10 ] && kill -0 $p 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
	kill -9 $p 2>/dev/null && echo "started" >code
	wait $p 2>/dev/null; c=$?
	[ -f code ] || echo $c >code
	ls | grep -v '^\(out\|err\|code\|files\)$' | sort >files # what it left behind
	[ "$(cat taken)" = mine ] || echo "taken was overwritten" >>files
}
expected() { # DIR: the result of an option error or an error of the machine, but for err and files
	mkdir "$1" && cd "$1" || exit 1
	echo 1 >code; : >out; : >err
	{ ls "$work/keys"; echo fecfwd; echo taken; } | sort >files
}
export LC_ALL=C
gso=differ; [ "$(uname)" = Linux ] && gso=same
n=0
compare() { # KIND ARGS
	n=$((n + 1)); d=$work/$n; mkdir "$d"
	printf '%s\n' "$1" >"$d/kind"; printf '%s\n' "$2" >"$d/args"
	(one "$d/old" "$old" "$2") & (one "$d/new" "$new" "$2") &
	[ $((n % 8)) = 0 ] && wait
}

udpc="-c -l 127.0.0.1:0 -r 127.0.0.1:9"
udps="-s -l 127.0.0.1:0 -r 127.0.0.1:9"
tunc="-c -l :0 -r 127.0.0.1:9 -tun t0 -tun-private-key c.private -tun-peer-key s.public -tun-auth-keyfile psk"
while read -r kind args; do
	case $kind in
	'' | '#'*) continue ;;
	old | new) echo "$args" >>"$d/want-$kind/err"; continue ;;
	oldfile) echo "$args" >>"$d/want-old/files"; sort -o "$d/want-old/files" "$d/want-old/files"; continue ;;
	esac
	args=$(echo "$args" | sed "s/UDPC/$udpc/; s/UDPS/$udps/; s/TUNC/$tunc/")
	compare "$kind" "$args"
	[ "$kind" = same ] || { (expected "$d/want-old"); (expected "$d/want-new"); }
done <<'CASES'
# usage
same
same -h
same -help
same -nosuch
same -timeout x
same -maxpkt
same plain UDPC
same UDPC plain -nosuch
same -c -l 127.0.0.1:0
same -c -r 127.0.0.1:9
same -s -l 127.0.0.1:0
same -l 127.0.0.1:0 -r 127.0.0.1:9
same -c -s -l 127.0.0.1:0 -r 127.0.0.1:9
# several wrong options
same UDPC -f 9 -target 0 -maxpkt 0
same UDPC -target 0 -maxpkt 0 -peer-max 999
same UDPS -maxpkt 0 -max-sessions 0
same UDPS -session-rate 0 -pipeline 9
same UDPC -tun-auth-alg gcm -pace x
same UDPC -pace x -pipeline 9
same UDPC -pipeline 9 -pipeline-tx 9 -gso -gso-limit 1
same UDPC -gso-limit 1 -shorteps 100
same UDPC -shorteps 1 -report-classes 1 -peer-max 999
same UDPC -peer-max 999 -minpar 999
same UDPC -minpar 999 -k -
same UDPC -local-peer localhost:0 -f 9
same UDPC -local-peer localhost:99999 -f 9
same UDPC -local-peer 0.0.0.0:domain -f 9
same TUNC -r localhost:0
same TUNC -r 0.0.0.0:domain
same -c -l 127.0.0.1:0 -minpar 999
same -c -l 127.0.0.1:0 -kfile none
same -c -l bad -r 127.0.0.1:9 -kfile none
same -c -l bad -r 127.0.0.1:99999
same TUNC -tun-allow-src x -tun-peer-key none
same TUNC -tun-peer-key none -maxpkt 9000
# derived values
same TUNC -maxpkt 1423
same TUNC -maxpkt 1422
same TUNC -maxpkt 1408 -k x
same TUNC -maxpkt 1404 -k x
same TUNC -tun-path-mtu 171
same TUNC -tun-path-mtu 172
same TUNC -tun-path-mtu 189 -kfile kfile
same TUNC
same TUNC -k -
same UDPC -k x -kfile kfile
same UDPC -kfile none -k x
same UDPC -kfile taken
same UDPC -minpar -1
same UDPC -f 20:0:20
same UDPC -f 20:0:20 -minpar 0 -shorteps 1 -steer
# it starts, and what it logs
same UDPC -pace 50M -pace-obs -trace tr -trace-leg x -status st
same UDPC -pipeline 2 -pipeline-tx 3 -pipe-prof
same UDPS -report-target -report-classes 20 -peer-max 25
same UDPS -pace 10M -pace-burst 20000 -pace-max 30000 -pace-delay 5ms
same UDPC -local-peer 127.0.0.1:5
same UDPC -wire-gso
same UDPC -gso
# addresses: names and services
same UDPC -local-peer localhost:5
same UDPC -local-peer nosuch.invalid:5
same UDPC -local-peer localhost:99999
same UDPC -local-peer 127.0.0.1:nosuchservice
same -c -l localhost:0 -r localhost:9
same -c -l 127.0.0.1:0 -r 127.0.0.1:domain
same -c -l 127.0.0.1:0 -r 127.0.0.1:nosuchservice
same -c -l 127.0.0.1:0 -r nosuch.invalid:9
same -c -l 127.0.0.1:0 -r nosuch.invalid:99999
same -c -l 192.0.2.1:9 -r 127.0.0.1:9
same -c -l : -r :
# the machine's errors, alone and in their order
same TUNC -tun-wire-trace taken
same TUNC -tun-wire-trace none/x -status none/x
same UDPC -trace taken -status none/x
same UDPC -status none/x -r nosuch.invalid:9
same UDPC -status none/x -status-optional
# both kinds: the option is reported first now
differ TUNC -tun-wire-trace taken -shorteps 1
	old open taken: file exists
	new -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
differ TUNC -tun-wire-trace taken -k x -kfile none
	old open taken: file exists
	new open none: no such file or directory
differ TUNC -tun-wire-trace taken -pace x
	old open taken: file exists
	new -pace x: want a rate of at least 1M bit/s (want a positive rate in bit/s, e.g. 500M)
differ UDPC -local-peer nosuch.invalid:5 -f 9
	old -local-peer "nosuch.invalid:5": lookup nosuch.invalid: no such host
	new -f "9": want k:m or k:min:max
differ UDPC -local-peer nosuch.invalid:0
	old -local-peer "nosuch.invalid:0": lookup nosuch.invalid: no such host
	new -local-peer "nosuch.invalid:0": want a unicast IPv4 address and nonzero UDP port
differ UDPC -status none/x -r 127.0.0.1:99999
	old status none/x: open none/.x.N: no such file or directory
	old -status none/x: open none/.x.N: no such file or directory
	new address 99999: invalid port
gso UDPC -gso -shorteps 1
	old -gso: Linux only
	new -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
gso UDPC -wire-gso -shorteps 1
	old -wire-gso unavailable: Linux only; using ordinary UDP sends
	old -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
	new -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
# a trace file isn't left behind, and -pace's line isn't logged, before an option error
differ TUNC -tun-wire-trace w -shorteps 1
	oldfile w
	old -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
	new -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
differ TUNC -tun-wire-trace w -r localhost:0
	oldfile w
	old -tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port
	new -tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port
differ UDPC -pace 50M -shorteps 1
	old pace: ceiling 50 Mbit/s (IPv4 packets, -k overhead counted at its largest), burst 16384 bytes, queue bounds 100ms and 8388608 bytes
	old -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
	new -shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss
# -pace's line comes after the wire trace is open
same TUNC -tun-wire-trace taken -pace 50M
CASES
wait
# -status's temporary file, the DNS server that was asked, and the options ignored since issue #93
norm() { sed 's/\/\.x\.[0-9][0-9]*/\/.x.N/; s/\(lookup [^ ]*\) on [^ ]*: /\1: /
	/^  -peer-max/{n;d;}; /^  -report-classes/{n;d;}; /^  -report-target/{n;d;}
	/: ignored, the loss reports/d' "$1"; }
bad=0
check() { # WANT GOT: compare two results
	for f in code out err files; do
		norm "$1/$f" >w; norm "$2/$f" >g
		cmp -s w g && continue
		[ $ok = 1 ] && echo "WRONG ($kind): $(cat args)"
		ok=0
		echo "  $f, $1 against $2:"; diff w g | head -5
	done
}
for d in $(ls "$work" | grep '^[0-9]*$' | sort -n); do
	cd "$work/$d" || exit 1
	kind=$(cat kind) ok=1
	[ "$kind" = gso ] && kind=$gso
	case $kind in
	same) check old new ;;
	*) check want-old old; check want-new new ;;
	esac
	[ $ok = 1 ] || bad=$((bad + 1))
done
echo "$n command lines, $bad wrong"
[ $bad = 0 ]
