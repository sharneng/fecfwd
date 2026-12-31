#!/usr/bin/env bash
# A/B integration harness (issue #73): two whole fecfwd processes, hub and spoke, in two Docker
# containers, over an impaired network (netem), with production flags, on two versions.
#
#   bench/ab.sh A B        A, B: a Linux fecfwd binary, or a git ref to build (e.g. v0.3.0 main)
#   MODE=quick bench/ab.sh v0.3.0 main
#
# MODE=quick: 1 run of each case, 20 s, no soak: checks the harness. MODE=full (the default):
# RUNS runs of each case, DUR seconds, then the soak. Results and report.md go to OUT
# (bench/out/ab-<date>/). See README, "A/B harness".
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)

# ---- settings (environment) ----
# Settings that narrow or change the matrix, when set: the plan records them, so a subset run is
# identifiable as one.
SUBSET=""
for v in SCENARIOS PROFILES STEADY_CASES RUNS DUR SOAK SOAK_DUR SOAK_CASE SOAK_LABELS OBFS; do
    [ -n "${!v+x}" ] && SUBSET="$SUBSET $v=${!v}"
done
SUBSET=${SUBSET# }
MODE=${MODE:-full}
if [ "$MODE" = quick ]; then
    RUNS=${RUNS:-1}; DUR=${DUR:-20}; SOAK=${SOAK:-0}
else
    RUNS=${RUNS:-5}; DUR=${DUR:-60}; SOAK=${SOAK:-1}
fi
SCENARIOS=${SCENARIOS:-"steady restart redial hostile churn mixed"}
[ "$SOAK" = 1 ] && SCENARIOS="$SCENARIOS soak"
PROFILES=${PROFILES:-"clean night-bad day overflow"}
STEADY_CASES=${STEADY_CASES:-"tun-tcp tun-udp udp-udp"}
BASE=${BASE:-night-bad}             # loss profile of the restart, redial, hostile and mixed scenarios
CHURN_S=${CHURN_S:-5}               # churn: the profile changes this often, cycling clean, night-bad, clean, day for the run's DUR
SOAK_DUR=${SOAK_DUR:-7200}
SOAK_CASE=${SOAK_CASE:-tun-tcp}
SOAK_LABELS=${SOAK_LABELS:-"A B"}
RATE=${RATE:-50}                    # Mbit/s of the UDP flow
FLOW_BURST=${FLOW_BURST:-1}         # packets back to back (overflow profile: OVERFLOW_BURST)
OVERFLOW_BURST=${OVERFLOW_BURST:-48}   # tuned on v0.3.0: about 3 % loss over TUN, with holes of 64+ packets
SPIKE=${SPIKE:-200}                 # spikes, night-spikes, day-spikes: this many packets back to back once a second as well, which overflows the bottleneck in one long run
STREAMS=${STREAMS:-4}               # parallel TCP streams
ATTACK_PPS=${ATTACK_PPS:-2000}
OLD_OPTS=${OLD_OPTS:--report-target} # mixed, -opt: report options of A, if it takes the old form
BIDI_UP=${BIDI_UP:-"-f 20:0:10 -minpar 2 -target 1 -shorteps 1"} # tun-bidi (reports-* only, old form): the spoke sends parity too
REPORTS_HUB=${REPORTS_HUB:-}; REPORTS_SPOKE=${REPORTS_SPOKE:-} # reports-*: more flags for both labels
NET=${NET:-10.73.0}                # the containers' /24: runs side by side need different ones
TUN_MTU=${TUN_MTU:-1384}            # production with obfs: 1402 - 18
OBFS=${OBFS:-1}                    # 0: no obfuscation, with the same device MTU
OUT=${OUT:-$repo/bench/out/ab-$(date +%Y%m%d-%H%M%S)}

# ---- loss profiles: netem on the hub's egress (the downlink that carries the parity) ----
# Fitted to production traces (issue #73, comment of 2026-12-23). The uplink has the delay and
# reordering only.
NETEM_CLEAN=${NETEM_CLEAN:-"delay 75ms reorder 0.1%"}
NETEM_NIGHT_BAD=${NETEM_NIGHT_BAD:-"delay 75ms loss gemodel 0.475% 0.58% 28.6% 0.092% reorder 0.3%"}
NETEM_DAY=${NETEM_DAY:-"delay 75ms loss gemodel 0.068% 0.39% 32.0% 12.8% reorder 0.1%"}
NETEM_OVERFLOW=${NETEM_OVERFLOW:-"delay 75ms reorder 0.1%"}
TBF_OVERFLOW=${TBF_OVERFLOW:-"rate 150mbit burst 32kb latency 5ms"} # shallow bottleneck after the delay
NETEM_UP=${NETEM_UP:-"delay 75ms reorder 0.1%"}
NETEM_SEED=${NETEM_SEED:-7300} # run n uses NETEM_SEED+n on both versions

# ---- command lines: production settings, in one place, in both option forms (issue #94) ----
# old: up to v0.4.1. new: "fecfwd [-s] [options] LOCAL WIRE". The script finds out which form each
# binary takes, and stops if the two forms don't come to the same settings. If you set one of these
# and the other side takes the other form, set its counterpart too.
for v in HUB SPOKE COMMON; do
    old=${v}_FLAGS new=${v}_NEW
    [ -n "${!old+x}" ] && GIVEN_OLD="${GIVEN_OLD:-} $old"
    [ -n "${!new+x}" ] && GIVEN_NEW="${GIVEN_NEW:-} $new"
done
HUB_FLAGS=${HUB_FLAGS:-"-s -f 20:0:10 -minpar 2 -target 1 -shorteps 1 -wire-gso"}
SPOKE_FLAGS=${SPOKE_FLAGS:-"-c -f 20:0 -pipeline 2"}
COMMON_FLAGS=${COMMON_FLAGS:-"-stats 1s"}
HUB_NEW=${HUB_NEW:-"-s -f 20:0:10 -o short-min=2 -o target=1! -o short-target=1 -o gso=64/"}
SPOKE_NEW=${SPOKE_NEW:-"-f 20:0 -o pipeline=/2"}
COMMON_NEW=${COMMON_NEW:-"-log-interval 1s"}
UDP_KEY=${UDP_KEY:-ab-harness-key}  # UDP mode's obfuscation key; in TUN mode it is derived from the PSK
if [ "$OBFS" = 1 ]; then
    TUN_K="-k -" UDP_K="-k $UDP_KEY" TUN_O="" UDP_O="-o obfs=file:/out/keys/obfs" TUN_OVH=96 # IPv4/UDP, FEC, authentication, obfs
else
    TUN_K="" UDP_K="" TUN_O="-o obfs=off" UDP_O="-o obfs=off" TUN_OVH=78
fi
TUN_HUB="-tun fec0 -maxpkt $TUN_MTU -l :41000 -tun-private-key /out/keys/s.private -tun-peer-key /out/keys/c.public -tun-auth-keyfile /out/keys/psk -tun-auth-alg gcm -tun-allow-src 10.91.0.2/32 $TUN_K"
TUN_SPOKE="-tun fec0 -maxpkt $TUN_MTU -l :0 -r $NET.10:41000 -tun-private-key /out/keys/c.private -tun-peer-key /out/keys/s.public -tun-auth-keyfile /out/keys/psk -tun-auth-alg gcm $TUN_K"
UDP_HUB="-l :41000 -r 127.0.0.1:5301 $UDP_K"
UDP_SPOKE="-l 127.0.0.1:5301 -r $NET.10:41000 $UDP_K"
TUN_NEW="$TUN_O -o mtu=$((TUN_MTU + TUN_OVH)) -o psk=file:/out/keys/psk -o cipher=gcm"
TUN_HUB_NEW="$TUN_NEW -o private-key=file:/out/keys/s.private -o peer-key=file:/out/keys/c.public -o tun-allow=10.91.0.2/32 tun:fec0 :41000"
TUN_SPOKE_NEW="$TUN_NEW -o private-key=file:/out/keys/c.private -o peer-key=file:/out/keys/s.public tun:fec0 $NET.10:41000"
UDP_HUB_NEW="$UDP_O udp:127.0.0.1:5301 :41000"
UDP_SPOKE_NEW="$UDP_O udp:127.0.0.1:5301 $NET.10:41000"

# ---- addresses ----
NET_SUBNET=$NET.0/24
HUB_IP=$NET.10
SPOKE_IP=$NET.20
SPOKE_IP2=$NET.21 # redial source
ATTACK_IP=$NET.30
ATTACK_ALIASES=$(for i in $(seq 100 131); do printf '%s.%d,' "$NET" "$i"; done)
ATTACK_ALIASES=${ATTACK_ALIASES%,}

if [ $# -ne 2 ]; then
    echo "usage: [MODE=quick|full] $0 A B   (Linux fecfwd binaries or git refs)" >&2
    exit 2
fi

name=fecfwd-ab-$$
image=fecfwd-ab:1
hub=$name-hub; spoke=$name-spoke; attacker=$name-attack
cleanup() {
    docker rm -f "$hub" "$spoke" "$attacker" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    [ -n "${churn_pid:-}" ] && kill "$churn_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# A fresh OUT only: old run files beside a new plan could be reported as this run's.
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
    echo "OUT $OUT exists and is not empty: give a new OUT" >&2
    trap - EXIT
    exit 2
fi
PLAN_ID=$(date +%s)-$$-$RANDOM # every run's meta carries it; the report rejects runs without it
mkdir -p "$OUT/bin/A" "$OUT/bin/B" "$OUT/keys"
case $(docker info --format '{{.Architecture}}') in
aarch64 | arm64) arch=arm64 ;;
x86_64 | amd64) arch=amd64 ;;
*) echo "unsupported Docker architecture" >&2; exit 1 ;;
esac

# binary LABEL ARG: copy ARG, or build the git ref ARG, to OUT/bin/LABEL/fecfwd
binary() {
    local dst=$OUT/bin/$1/fecfwd
    if [ -f "$2" ]; then
        cp "$2" "$dst"
        echo "$1: $2 (file, sha256 $(shasum -a 256 "$dst" | cut -c1-12))"
        return
    fi
    local src rev
    rev=$(git -C "$repo" rev-parse --short "$2^{commit}")
    src=$(mktemp -d)
    git -C "$repo" archive "$rev" | tar -x -C "$src"
    (cd "$src" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -o "$dst" .)
    rm -rf "$src"
    echo "$1: $2 ($rev)"
}
{
    binary A "$1"
    binary B "$2"
} | tee "$OUT/versions.txt"
(cd "$repo" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -o "$OUT/bin/abtool" ./bench/abtool)

umask 077
for peer in s c; do
    openssl genpkey -algorithm X25519 -out "$OUT/keys/$peer.pem" 2>/dev/null
    openssl pkey -in "$OUT/keys/$peer.pem" -outform DER | tail -c 32 >"$OUT/keys/$peer.private"
    openssl pkey -in "$OUT/keys/$peer.pem" -pubout -outform DER | tail -c 32 >"$OUT/keys/$peer.public"
done
openssl rand 32 >"$OUT/keys/psk"
printf '%s\n' "$UDP_KEY" >"$OUT/keys/obfs"
umask 022

if ! docker image inspect "$image" >/dev/null 2>&1; then
    printf 'FROM alpine:3.22\nRUN apk add --no-cache iperf3 iproute2 iproute2-tc procps\n' |
        docker build -q -t "$image" - >/dev/null
fi
docker network create --internal --subnet "$NET_SUBNET" "$name" >/dev/null
for c in "$hub:$HUB_IP" "$spoke:$SPOKE_IP" "$attacker:$ATTACK_IP"; do
    docker run -d --name "${c%%:*}" --network "$name" --ip "${c##*:}" --cap-add NET_ADMIN \
        --device /dev/net/tun --mount "type=bind,source=$OUT,target=/out" "$image" sleep infinity >/dev/null
done
docker exec "$spoke" ip addr add "$SPOKE_IP2/24" dev eth0
docker exec "$attacker" sh -c "for a in \$(echo $ATTACK_ALIASES | tr , ' '); do ip addr add \$a/24 dev eth0; done"

x() { docker exec "$@"; }

# form LABEL: which options LABEL's binary takes, by its help: old or new.
form() {
    local h
    h=$(x "$hub" "/out/bin/$1/fecfwd" -h 2>&1) || true
    case $h in
    "usage: fecfwd [-s] [options] LOCAL WIRE"*) echo new ;;
    *"  -tun-auth-keyfile "*) echo old ;;
    *) echo "$1: can't tell which options it takes: its -h shows neither form" >&2; return 1 ;;
    esac
}

# options LABEL SIDE LEG: the options of SIDE (hub, spoke) in the form that LABEL takes.
options() {
    local f=form_$1
    case ${!f}-$2-$3 in
    old-hub-tun) echo "$HUB_FLAGS $COMMON_FLAGS $TUN_HUB" ;;
    old-hub-udp) echo "$HUB_FLAGS $COMMON_FLAGS $UDP_HUB" ;;
    old-spoke-tun) echo "$SPOKE_FLAGS $COMMON_FLAGS $TUN_SPOKE" ;;
    old-spoke-udp) echo "$SPOKE_FLAGS $COMMON_FLAGS $UDP_SPOKE" ;;
    new-hub-tun) echo "$HUB_NEW $COMMON_NEW $TUN_HUB_NEW" ;;
    new-hub-udp) echo "$HUB_NEW $COMMON_NEW $UDP_HUB_NEW" ;;
    new-spoke-tun) echo "$SPOKE_NEW $COMMON_NEW $TUN_SPOKE_NEW" ;;
    new-spoke-udp) echo "$SPOKE_NEW $COMMON_NEW $UDP_SPOKE_NEW" ;;
    esac
}

# effective LABEL OPTIONS: the settings in effect, one per line, in the same words for both forms.
effective() {
    local f=form_$1
    if [ "${!f}" = old ]; then
        x "$hub" sh -c "exec /out/bin/abtool settings old $2"
    else
        x "$hub" sh -c "set -o pipefail; /out/bin/$1/fecfwd -check $2 | /out/bin/abtool settings new"
    fi
}

form_A=$(form A)
form_B=$(form B)
for pair in "old:${GIVEN_NEW:-}:_FLAGS:_NEW" "new:${GIVEN_OLD:-}:_NEW:_FLAGS"; do
    IFS=: read -r f given want other <<<"$pair"
    [ "$form_A" = "$f" ] || [ "$form_B" = "$f" ] || continue
    for v in $given; do
        w=${v%"$other"}$want
        case " ${GIVEN_OLD:-} ${GIVEN_NEW:-} " in
        *" $w "*) ;;
        *) echo "$v is set, but A or B takes the $f option form: set $w too" >&2; exit 2 ;;
        esac
    done
done
case " $OBFS $SCENARIOS " in
" 0 "*hostile*) echo "hostile: the attacker wraps its packets, so it needs OBFS=1" >&2; exit 2 ;;
esac
case " $SCENARIOS " in
*" reports-"*) [ "$form_B" = old ] || { echo "reports-*: B needs -peer-max 0, which only builds from before the new option form have" >&2; exit 2; } ;;
esac
mkdir "$OUT/settings"
for leg in tun udp; do
    for side in hub spoke; do
        for lb in A B; do
            effective $lb "$(options $lb $side $leg)" >"$OUT/settings/$lb-$side-$leg"
        done
        if ! diff "$OUT/settings/A-$side-$leg" "$OUT/settings/B-$side-$leg" >&2; then
            echo "the $side's settings of A (<) and B (>) differ on the $leg leg" >&2
            exit 1
        fi
    done
done
echo "option form: A $form_A, B $form_B; the same settings on both" | tee -a "$OUT/versions.txt"

netem_of() {
    case $1 in
    clean) echo "$NETEM_CLEAN" ;;
    night-bad | night-spikes) echo "$NETEM_NIGHT_BAD" ;;
    day | day-spikes) echo "$NETEM_DAY" ;;
    overflow | spikes) echo "$NETEM_OVERFLOW" ;;
    *) echo "unknown profile $1" >&2; exit 1 ;;
    esac
}

# profile NAME [change]: set the hub's downlink to profile NAME. change (churn) keeps the
# qdisc and its queue, so a switch drops nothing; it needs a netem-only profile.
profile() {
    if [ "${2:-}" = change ]; then
        # shellcheck disable=SC2046
        x "$hub" tc qdisc change dev eth0 root handle 1: netem limit 100000 $(netem_of "$1") seed "$seed"
        return
    fi
    profile_on "$hub" "$1" "$seed"
}

# profile_on CONTAINER NAME SEED: what CONTAINER sends goes through profile NAME.
profile_on() {
    x "$1" tc qdisc del dev eth0 root 2>/dev/null || true
    # shellcheck disable=SC2046
    x "$1" tc qdisc replace dev eth0 root handle 1: netem limit 100000 $(netem_of "$2") seed "$3"
    case $2 in
    overflow | *spikes)
        # shellcheck disable=SC2086
        x "$1" tc qdisc add dev eth0 parent 1:1 handle 10: tbf $TBF_OVERFLOW ;;
    esac
}

# start SIDE BIN IDX DIR FLAGS...: run fecfwd in SIDE's container, log to DIR/<side>.<idx>.log
start() {
    local c=$1 side bin=$2 idx=$3 dir=$4
    shift 4
    if [ "$c" = "$hub" ]; then side=hub; else side=spoke; fi
    x -d "$c" sh -c "exec /out/bin/$bin/fecfwd $* >$dir/$side.$idx.log 2>&1"
}

stopfec() { x "$1" sh -c 'pkill -TERM -x fecfwd; for i in $(seq 50); do pgrep -x fecfwd >/dev/null || exit 0; sleep 0.1; done; pkill -KILL -x fecfwd' || true; }

reset() {
    for c in "$hub" "$spoke" "$attacker"; do
        x "$c" sh -c 'pkill -x fecfwd; pkill -x iperf3; pkill -x abtool; ip link del fec0 2>/dev/null; true'
    done
    x "$spoke" ip route del "$HUB_IP/32" 2>/dev/null || true
    x "$spoke" tc qdisc del dev eth0 root 2>/dev/null || true
    # shellcheck disable=SC2046
    x "$spoke" tc qdisc replace dev eth0 root netem limit 100000 $NETEM_UP seed "$seed"
    sleep 0.3
}

tun_up() {
    for c in "$hub:10.91.0.1" "$spoke:10.91.0.2"; do
        x "${c%%:*}" sh -c "ip tuntap add dev fec0 mode tun && ip link set fec0 mtu $TUN_MTU up && ip addr add ${c##*:}/24 dev fec0"
    done
}

# mark DIR: the action's time (the containers' clock), from which the report measures resume
mark() { echo "action_at_ns=$(x "$spoke" /out/bin/abtool now)" >>"$1/meta"; }

# run_case SCENARIO CASE LABEL HUBBIN SPOKEBIN RUN PROFILE [ACTION] [HUB_EXTRA] [SPOKE_EXTRA]
# CASE is LEG-TRAFFIC: tun-tcp, tun-udp, udp-udp, tun-bidi, with an optional prefix (hub-, spoke-).
# bidi is a UDP flow each way, both through PROFILE.
run_case() {
    local sc=$1 cs=$2 lb=$3 hb=$4 sb=$5 n=$6 prof=$7 action=${8:-} hx=${9:-} sx=${10:-}
    local lt=${cs#hub-}
    lt=${lt#spoke-}
    local leg=${lt%-*} traffic=${lt#*-} dur=$DUR runs=$RUNS
    [ "$sc" = soak ] && dur=$SOAK_DUR && runs=1
    if [ -n "${PLAN:-}" ]; then
        echo "run $sc $cs $lb $n $dur" >>"$OUTPLAN"
        return
    fi
    local d=/out/$sc/$cs/$lb/run$n hd
    hd=$OUT/$sc/$cs/$lb/run$n
    mkdir -p "$hd"
    local burst=$FLOW_BURST
    case $prof in
    overflow) burst=$OVERFLOW_BURST ;;
    *spikes) burst="$burst -spike $SPIKE" ;;
    esac
    printf '%s %-16s %-14s run %s ... ' "$sc" "$cs" "$lb" "$n"
    seed=$((NETEM_SEED + n)) # the same loss sequence for A and B in a run
    reset
    profile "$prof"
    [ "$traffic" = bidi ] && profile_on "$spoke" "$prof" $((seed + 1000))
    local hf sf hform=form_$hb sform=form_$sb iv=1
    [ "$sc" = soak ] && iv=60
    [ "$leg" = tun ] && tun_up
    # hx and sx, more options, are in the old form: only runs of old builds have any
    hf="$(options "$hb" hub "$leg") $hx"
    sf="$(options "$sb" spoke "$leg") $sx"
    local hs ss
    hs=$(effective "$hb" "$hf" | paste -sd ' ' -)
    ss=$(effective "$sb" "$sf" | paste -sd ' ' -)
    cat >"$hd/meta" <<EOF
scenario=$sc
case=$cs
label=$lb
hub=$hb
spoke=$sb
run=$n
seed=$seed
profile=$prof
seconds=$dur
mode=$MODE
runs_expected=$runs
plan_id=$PLAN_ID
leg=$leg
action=$action
baseline=steady-$BASE
hub_form=${!hform}
spoke_form=${!sform}
hub_flags=$hf
spoke_flags=$sf
hub_settings=$hs
spoke_settings=$ss
EOF
    x -d "$hub" sh -c "exec /out/bin/abtool sample -i ${iv}s -o $d/hub.samples"
    x -d "$spoke" sh -c "exec /out/bin/abtool sample -i ${iv}s -o $d/spoke.samples"
    start "$hub" "$hb" 0 "$d" "$hf"
    start "$spoke" "$sb" 0 "$d" "$sf"
    local srv=127.0.0.1
    if [ "$leg" = tun ]; then
        srv=10.91.0.1
        local ok=0
        for _ in $(seq 30); do
            if x "$spoke" ping -c 1 -W 1 10.91.0.1 >/dev/null 2>&1; then ok=1; break; fi
        done
        [ $ok = 1 ] || echo "(tunnel did not come up) "
    else
        sleep 1
    fi
    if [ "$traffic" = tcp ]; then
        x -d "$hub" sh -c "exec iperf3 -s -B $srv -p 5201 >$d/iperf-server.log 2>&1"
    else
        x -d "$hub" sh -c "exec /out/bin/abtool flow-server -l $srv:5301 -rate $RATE -burst $burst 2>$d/flow-server.log"
    fi
    if [ "$traffic" = bidi ]; then
        x -d "$spoke" sh -c "exec /out/bin/abtool flow-server -l 10.91.0.2:5302 -rate $RATE -burst $burst 2>$d/flow-server-up.log"
    fi
    sleep 0.5
    local tpid
    echo "traffic_start_ns=$(x "$spoke" /out/bin/abtool now)" >>"$hd/meta"
    # The traffic client's exit status goes to traffic.status (timeout: 124).
    if [ "$traffic" = tcp ]; then
        { st=0; x "$spoke" timeout $((dur + 60)) iperf3 -c 10.91.0.1 -p 5201 -R -P "$STREAMS" -t "$dur" --json >"$hd/traffic.json" 2>"$hd/traffic.err" || st=$?
          echo $st >"$hd/traffic.status"; } &
    else
        local dst=127.0.0.1:5301
        [ "$leg" = tun ] && dst=10.91.0.1:5301
        { st=0; x "$spoke" timeout $((dur + 60)) /out/bin/abtool flow-client -r $dst -t "${dur}s" -o "$d/traffic.json" 2>"$hd/traffic.err" || st=$?
          echo $st >"$hd/traffic.status"; } &
    fi
    tpid=$!
    if [ "$traffic" = bidi ]; then
        x -d "$hub" sh -c "exec timeout $((dur + 60)) /out/bin/abtool flow-client -r 10.91.0.2:5302 -t ${dur}s -o $d/traffic-up.json 2>$d/traffic-up.err"
    fi
    case $action in
    restart-hub)
        sleep $((dur / 2)); mark "$hd"; stopfec "$hub"; start "$hub" "$hb" 1 "$d" "$hf" ;;
    restart-spoke)
        sleep $((dur / 2)); mark "$hd"; stopfec "$spoke"; start "$spoke" "$sb" 1 "$d" "$sf" ;;
    redial)
        # The spoke comes back from a new address and port; the hub still holds the old session.
        sleep $((dur / 2)); mark "$hd"; stopfec "$spoke"
        x "$spoke" ip route replace "$HUB_IP/32" dev eth0 src "$SPOKE_IP2"
        start "$spoke" "$sb" 1 "$d" "$sf" ;;
    hostile)
        local am=udp ak="-k $UDP_KEY"
        [ "$leg" = tun ] && am=tun && ak="-kpsk /out/keys/psk"
        sleep 3
        x "$attacker" /out/bin/abtool attack -r "$HUB_IP:41000" -mode $am $ak -ips "$ATTACK_ALIASES" \
            -pps "$ATTACK_PPS" -t "$((dur - 6))s" >"$hd/attack.txt" 2>&1 ;;
    churn)
        local seq_="clean night-bad clean day" t=0
        while [ $t -lt "$dur" ]; do
            for p in $seq_; do
                [ $t -ge "$dur" ] && break
                [ $t -gt 0 ] && profile "$p" change
                echo "$t $p" >>"$hd/churn.txt"
                sleep "$CHURN_S"
                t=$((t + CHURN_S))
            done
        done ;;
    esac
    wait $tpid || true
    sleep 2 # one more stats line
    stopfec "$hub"
    stopfec "$spoke"
    x "$hub" pkill -x abtool || true
    x "$spoke" pkill -x abtool || true
    x "$hub" pkill -x iperf3 || true
    grep -h -o '"bits_per_second":[[:space:]]*[0-9.e+]*' "$hd/traffic.json" 2>/dev/null | tail -1 |
        awk -F: '{printf "%.1f Mbit/s\n", $2/1e6}' || echo "no traffic result"
    [ -s "$hd/traffic.json" ] || echo "  (no traffic result)"
}

# matrix runs every case; with PLAN set, run_case only lists it in the plan.
matrix() {
for sc in $SCENARIOS; do
    for n in $(seq "$RUNS"); do
        [ "$sc" = soak ] && [ "$n" -gt 1 ] && break
        case $sc in
        steady)
            for prof in $PROFILES; do
                for cs in $STEADY_CASES; do
                    for lb in A B; do run_case steady-$prof $cs $lb $lb $lb "$n" "$prof"; done
                done
            done ;;
        restart)
            for cs in hub-tun-tcp spoke-tun-tcp hub-tun-udp spoke-tun-udp hub-udp-udp spoke-udp-udp; do
                for lb in A B; do run_case restart $cs $lb $lb $lb "$n" "$BASE" "restart-${cs%%-*}"; done
            done ;;
        redial)
            for cs in tun-tcp tun-udp udp-udp; do
                for lb in A B; do run_case redial $cs $lb $lb $lb "$n" "$BASE" redial; done
            done ;;
        hostile)
            for cs in tun-tcp udp-udp; do
                for lb in A B; do run_case hostile $cs $lb $lb $lb "$n" "$BASE" hostile; done
            done ;;
        churn)
            for cs in tun-tcp udp-udp; do
                for lb in A B; do run_case churn $cs $lb $lb $lb "$n" clean churn; done
            done ;;
        mixed)
            # -opt: A with its own report options, which the new form doesn't have or need
            for cs in tun-tcp udp-udp; do
                run_case mixed $cs hubA-spokeB A B "$n" "$BASE"
                run_case mixed $cs hubB-spokeA B A "$n" "$BASE"
                [ "$form_A" = old ] || continue
                run_case mixed $cs hubA-spokeB-opt A B "$n" "$BASE" "" "$OLD_OPTS" ""
                run_case mixed $cs hubB-spokeA-opt B A "$n" "$BASE" "" "" "$OLD_OPTS"
            done ;;
        reports-*)
            # Issue #93, not in the default matrix: build B at both ends, with long loss runs left
            # out of the reports, and with all loss reported. The order alternates.
            local lbs="leave all"
            [ $((n % 2)) = 0 ] && lbs="all leave"
            for lb in $lbs; do
                local px=""
                [ $lb = all ] && px="-peer-max 0"
                for cs in tun-bidi tun-udp; do
                    local ux=""
                    [ $cs = tun-bidi ] && ux="$BIDI_UP"
                    run_case "$sc" $cs $lb B B "$n" "${sc#reports-}" "" "$px $REPORTS_HUB -status /out/$sc/$cs/$lb/run$n/hub.status" "$px $ux $REPORTS_SPOKE -status /out/$sc/$cs/$lb/run$n/spoke.status"
                done
            done ;;
        soak)
            for lb in $SOAK_LABELS; do run_case soak "$SOAK_CASE" $lb $lb $lb 1 "$BASE"; done ;;
        *) echo "unknown scenario $sc" >&2; exit 2 ;;
        esac
    done
done
}

# The plan: every run this invocation will make. The report checks against it, so a stopped or
# partial matrix can't look complete.
# Written to a temporary file and renamed once complete; "end N" closes it.
printf 'id=%s\nmode=%s\nsubset=%s\n' "$PLAN_ID" "$MODE" "$SUBSET" >"$OUT/plan.tmp"
OUTPLAN=$OUT/plan.tmp
PLAN=1 matrix
echo "end $(grep -c '^run ' "$OUT/plan.tmp")" >>"$OUT/plan.tmp"
mv "$OUT/plan.tmp" "$OUT/plan"
echo "results: $OUT ($(grep -c '^run ' "$OUT/plan") runs planned)"
matrix

(cd "$repo" && go run ./bench/abtool report "$OUT") >"$OUT/report.md"
echo "report: $OUT/report.md"
