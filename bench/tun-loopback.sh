#!/bin/sh
# Local isolated Linux integration. Usage: bench/tun-loopback.sh LINUX_BINARY IMAGE
# (bench/ab.sh's mixed scenario runs two versions together.)
# IMAGE must contain iproute2, ping, and python3, and /dev/net/tun must be available.
set -eu
binary=$(realpath "$1")
image=$2
tmp=$(mktemp -d)
name="fec-tun-test-$$"
server="$name-s"
client="$name-c"
cleanup() {
    docker rm -f "$server" "$client" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM
umask 077
cp "$binary" "$tmp/fecfwd"
for peer in s c; do
    openssl genpkey -algorithm X25519 -out "$tmp/$peer.pem"
    openssl pkey -in "$tmp/$peer.pem" -outform DER | tail -c 32 > "$tmp/$peer.private"
    openssl pkey -in "$tmp/$peer.pem" -pubout -outform DER | tail -c 32 > "$tmp/$peer.public"
done
openssl rand 32 > "$tmp/psk"
docker network create --internal "$name" >/dev/null
for case in "gmac 2 1 file:/test/psk" "gcm 3 1 derived" "gcm 2 3 file:/test/psk" "poly1305 2 1 file:/test/psk" "chacha20poly1305 2 3 derived"; do
    set -- $case
    mode=$1
    rx=$2
    tx=$3
    psk=$4
    echo "TUN $mode RX=$rx TX=$tx psk=$psk"
    for side in "$server" "$client"; do
        docker run -d --name "$side" --network "$name" --cap-add NET_ADMIN --device /dev/net/tun \
            --mount "type=bind,source=$tmp,target=/test" "$image" sleep 300 >/dev/null
        docker exec "$side" ip tuntap add dev fec0 mode tun
        docker exec "$side" ip link set fec0 mtu 1340 up
    done
    docker exec "$server" ip addr add 10.91.0.1/24 dev fec0
    docker exec "$client" ip addr add 10.91.0.2/24 dev fec0
    docker exec "$client" ip addr add 10.91.0.3/24 dev fec0
    server_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")
    extra=""
    # The live settings are in a config file, which both ends reload during the traffic below.
    printf 'fec = 20:10\n' > "$tmp/live.conf"
    if [ "$tx" = 1 ]; then
        printf 'fec = 20:10\npace = 100M:100ms\n' > "$tmp/live.conf"
        extra="-debug pace-obs -o trace=bench:/test/trace-$mode"
    fi
    common="-config /test/live.conf -o cipher=$mode -o psk=$psk -o pipeline=$tx/$rx -o gso=64/ -log-interval 1s"
    docker exec -d "$server" sh -c "exec /test/fecfwd -s $common $extra \
        -o private-key=file:/test/s.private -o peer-key=file:/test/c.public -o tun-allow=10.91.0.2/32 \
        tun:fec0 :41000 >/test/$mode-$tx-server.log 2>&1"
    docker exec -d "$client" sh -c "exec /test/fecfwd $common \
        -o private-key=file:/test/c.private -o peer-key=file:/test/s.public \
        tun:fec0 $server_ip:41000 >/test/$mode-$tx-client.log 2>&1"
    if ! docker exec "$client" ping -I 10.91.0.2 -c 10 -i 0.2 -W 1 10.91.0.1; then
        cat "$tmp/$mode-$tx-server.log" "$tmp/$mode-$tx-client.log"
        exit 1
    fi
    docker exec "$server" ping -c 2 -s 1312 -W 2 10.91.0.2
    docker exec -d "$server" python3 -u -c '
import socket, threading
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.91.0.1",5001))
    while True:
        b,a=s.recvfrom(2048); s.sendto(b,a)
threading.Thread(target=udp,daemon=True).start()
s=socket.socket(); s.bind(("10.91.0.1",5002)); s.listen()
while True:
    c,_=s.accept()
    with c:
        while True:
            b=c.recv(65536)
            if not b: break
            c.sendall(b)
'
    sleep 1
    (
        i=0
        while [ ! -e "$tmp/stop" ]; do
            i=$((i + 1))
            case $((i % 4)) in
            0) printf 'fec = 20:10\n' ;;
            1) printf 'fec = 20:0:20\ntarget = 1\n' ;;
            2) printf 'fec = 20:0\nblock-timeout = 2ms\n' ;;
            3) printf 'fec = 20:2:8\nshort-target = 0.5\n' ;;
            esac > "$tmp/live.new"
            if [ "$tx" = 1 ]; then
                echo "pace = $((i % 3 + 1))00M:20ms" >> "$tmp/live.new"
            fi
            mv "$tmp/live.new" "$tmp/live.conf"
            docker exec "$server" pkill -HUP fecfwd
            docker exec "$client" pkill -HUP fecfwd
        done
    ) &
    reloads=$!
    docker exec "$client" python3 -c '
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.bind(("10.91.0.2",0))
for i in range(1000):
    b=bytes([i%256])*1200; s.sendto(b,("10.91.0.1",5001)); assert s.recv(2048)==b
s=socket.create_connection(("10.91.0.1",5002),timeout=5,source_address=("10.91.0.2",0))
b=bytes(range(256))*128
for _ in range(512):
    s.sendall(b); chunks=bytearray()
    while len(chunks)<len(b):
        part=s.recv(len(b)-len(chunks)); assert part; chunks.extend(part)
    assert chunks==b
print("UDP and 16 MiB TCP echo passed")
'
    touch "$tmp/stop"
    wait "$reloads"
    rm "$tmp/stop"
    for end in server client; do
        n=$(grep -c 'reload: fec' "$tmp/$mode-$tx-$end.log" || true)
        echo "$end: $n reloads"
        if [ "$n" -lt 4 ] || grep -E 'reload refused|panic|DATA RACE' "$tmp/$mode-$tx-$end.log"; then
            echo "$end: reload failed" >&2
            exit 1
        fi
    done
    if docker exec "$client" ping -I 10.91.0.3 -c 1 -W 1 10.91.0.1; then
        echo "hub accepted a disallowed source" >&2
        exit 1
    fi
    # Flush the trace on TERM, when enabled.
    docker exec "$server" pkill -TERM fecfwd || true
    docker exec "$client" pkill -TERM fecfwd || true
    sleep 1
    # Both ends sent and took authenticated packets, and nothing was refused.
    for end in server client; do
        line=$(grep 'wiretx' "$tmp/$mode-$tx-$end.log" | tail -n 1)
        echo "$line" | grep -Eq ' badsize 0 badseq 0 .* badtag 0 badsession 0 badhandshakemac 0 .* wiretx [1-9][0-9]*/.* wirerx [1-9]' || {
            echo "$end: wrong counters: $line" >&2
            exit 1
        }
    done
    tail -n 2 "$tmp/$mode-$tx-server.log"
    tail -n 2 "$tmp/$mode-$tx-client.log"
    docker rm -f "$server" "$client" >/dev/null
done
