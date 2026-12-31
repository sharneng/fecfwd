#!/bin/sh
# In-container loopback load: iperf3 -R through fecfwd client (decodes 20:10) and server (encodes 20:10).
# Usage (from the repo root, Docker): GOOS=linux CGO_ENABLED=0 go build -tags pprof -o bench/fecfwd . && \
#   docker run --rm -v "$PWD/bench":/b -e DROP=0.2 -e RATE=100 -e T=240 -e LABEL=x alpine:3.22 /b/loopback.sh
# Results (logs, pprof heaps, RSS, CPU) land in bench/out/LABEL. TRACE=1: both ends also -trace into bench/out/LABEL/trace.
# ENC_ARGS: more flags for the encoding end (the server), e.g. "-pace 500M -pace-obs".
# FS, FC: the server's and the client's build, if not the same (F). REV= (empty): the client sends.
apk add -q iperf3 socat curl >/dev/null
F=${F:-/b/fecfwd}; FS=${FS:-$F}; FC=${FC:-$F}; D=/b/out/${LABEL:-run}; mkdir -p $D
RATE=${RATE:-100}; T=${T:-60}
iperf3 -s -B 127.0.0.1 -p 5299 >$D/s.log 2>&1 &
$FS -s -l 127.0.0.1:5311 -r 127.0.0.1:5299 -f 20:10 ${KEY:+-k $KEY} ${TRACE:+-trace $D/trace -trace-leg bench} $ENC_ARGS -stats 5s -pprof 127.0.0.1:6061 >$D/enc.log 2>&1 &
ENC=$!
$FC -c -l 127.0.0.1:5310 -r 127.0.0.1:5311 -f 20:1 -drop ${DROP:-0} ${KEY:+-k $KEY} ${TRACE:+-trace $D/trace -trace-leg bench} -stats 5s -pprof 127.0.0.1:6060 >$D/dec.log 2>&1 &
DEC=$!
socat TCP-LISTEN:5310,bind=127.0.0.1,reuseaddr,fork TCP:127.0.0.1:5299 &
sleep 1
ticks(){ awk '{print $14+$15}' /proc/$1/stat; }
E0=$(ticks $ENC); D0=$(ticks $DEC); T0=$(date +%s)
iperf3 -c 127.0.0.1 -p 5310 -u ${REV--R} -b ${RATE}M -l 1300 -t $T >$D/iperf.txt 2>&1 &
IP=$!
sleep $((T - 5))
curl -s -o $D/dec.heap http://127.0.0.1:6060/debug/pprof/heap
curl -s -o $D/enc.heap http://127.0.0.1:6061/debug/pprof/heap
curl -s -o $D/dec.allocs http://127.0.0.1:6060/debug/pprof/allocs
curl -s -o $D/enc.allocs http://127.0.0.1:6061/debug/pprof/allocs
{ echo dec; grep -E 'VmRSS|VmHWM' /proc/$DEC/status; echo enc; grep -E 'VmRSS|VmHWM' /proc/$ENC/status; } >$D/rss.txt
wait $IP
E1=$(ticks $ENC); D1=$(ticks $DEC); T1=$(date +%s)
echo "$E0 $E1 $D0 $D1 $T0 $T1" | awk '{printf "cpu%% enc %.1f dec %.1f\n", ($2-$1)/($6-$5), ($4-$3)/($6-$5)}' | tee $D/cpu.txt
sleep 6
tail -4 $D/iperf.txt
cat $D/rss.txt
