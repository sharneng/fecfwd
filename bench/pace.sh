#!/bin/sh
# -pace acceptance (issue #16): a veth pair across two network namespaces, fq on the sender's
# veth, a fecfwd server (-f 20:10) in namespace a fed line-rate bursts by pacecheck gen (standing
# in for WireGuard), and pacecheck recv in namespace b timestamping every wire packet on arrival.
# Runs the same stream with -pace off and on, and reports rate per 10 ms window, delivered
# counts, queueing delay and the server's CPU. A third run, "kernel", leaves fecfwd out: the
# generator paces its own socket and sends straight to recv. It shows what fq achieves on this
# host; judge fecfwd against it. (In Docker Desktop/OrbStack on a Mac, fq's watchdog fires ~2 ms
# late, and even the kernel run delivers well under the cap: run this on a Linux host. It passes
# on the vsjc hub, x86_64, kernel 5.15.)
#
# From the repo root (Docker; the container needs --privileged for namespaces and tc):
#   GOOS=linux CGO_ENABLED=0 go build -o bench/fecfwd . && \
#   GOOS=linux CGO_ENABLED=0 go build -o bench/pacecheck-bin ./bench/pacecheck && \
#   docker run --rm --privileged -v "$PWD/bench":/b alpine:3.22 /b/pace.sh
# Knobs: RATE (bit/s, default 200000000), N (data packets, 40000), BURST (400), GAP (100ms),
# FLOW_LIMIT (fq flow_limit, 2000), QUANTUM (fq quantum, bytes; default fq's 3028 at MTU 1500;
# fq's initial_quantum is 10 MTU, 15140: recv's burst allowance is their sum).
# Exits nonzero if any check failed, after all runs (the -pace off run checks counts only).
set -e
apk add -q iproute2 >/dev/null
F=${F:-/b/fecfwd}; P=${P:-/b/pacecheck-bin}
RATE=${RATE:-200000000}; N=${N:-40000}; BURST=${BURST:-400}; GAP=${GAP:-100ms}; FLOW_LIMIT=${FLOW_LIMIT:-2000}

ip netns add a; ip netns add b
ip link add va netns a type veth peer name vb netns b
ip -n a addr add 10.99.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n b addr add 10.99.0.2/24 dev vb; ip -n b link set vb up; ip -n b link set lo up
QUANTUM=${QUANTUM:-3028}
tc -n a qdisc replace dev va root fq flow_limit $FLOW_LIMIT quantum $QUANTUM
tc -n a qdisc show dev va
RC=0
ticks() { awk '{print $14+$15}' /proc/$1/stat; }

run() { # $1: label, $2: -pace value (empty: off)
	echo "== $1"
	ip netns exec a $F -s -l 10.99.0.1:7000 -r 127.0.0.1:7001 -f 20:10 ${2:+-pace $2} >/tmp/fecfwd-$1.log 2>&1 &
	FP=$!
	ip netns exec a $P gen -l 127.0.0.1:7001 -n $N -burst $BURST -gap $GAP 2>/tmp/gen-$1.log &
	GP=$!
	sleep 0.3
	C0=$(ticks $FP); T0=$(cut -d' ' -f1 /proc/uptime)
	ip netns exec b $P recv -l 10.99.0.2:7002 -server 10.99.0.1:7000 -n $N -burst $BURST -rate ${2:-0} -allow $((15140 + QUANTUM)) -idle 1s || RC=1
	C1=$(ticks $FP); T1=$(cut -d' ' -f1 /proc/uptime)
	wait $GP
	awk -v c=$((C1 - C0)) -v t0=$T0 -v t1=$T1 'BEGIN{printf "fecfwd server CPU: %.1f %% of a core over the run\n", c / (t1 - t0)}'
	grep -h pace /tmp/fecfwd-$1.log || true
	kill $FP; wait $FP 2>/dev/null || true
	tc -n a -s qdisc show dev va | grep -E 'dropped|flows_plimit' | tr -s ' ' | sed 's/^/qdisc: /'
}
kernel() {
	echo "== kernel (no fecfwd: gen paces its own socket)"
	ip netns exec b $P recv -direct -l 10.99.0.2:7003 -n $N -burst $((BURST * 3 / 2)) -k 20 -m 0 -rate $RATE -allow $((15140 + QUANTUM)) -idle 1s &
	RP=$!
	sleep 0.3
	ip netns exec a $P gen -to 10.99.0.2:7003 -pace $RATE -n $N -burst $((BURST * 3 / 2)) -gap $GAP 2>/dev/null
	wait $RP || RC=1
	tc -n a -s qdisc show dev va | grep -E 'dropped|flows_plimit' | tr -s ' ' | sed 's/^/qdisc: /'
}
run off ""
run on $RATE
kernel
[ $RC = 0 ] && echo "== all checks passed" || echo "== some checks FAILED"
exit $RC
