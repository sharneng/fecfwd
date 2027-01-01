#!/bin/sh
# TUN links with each kind of psk, between two versions (issue #96), in Docker.
# Usage: bench/psk-links.sh NEW OLD IMAGE
# NEW: a Linux binary with psk = derived. OLD: v0.4.1. IMAGE: with iproute2, ping and /dev/net/tun.
set -eu
new=$(realpath "$1")
old=$(realpath "$2")
image=$3
tmp=$(mktemp -d)
name="fec-psk-test-$$"
server="$name-s"
client="$name-c"
cleanup() {
    docker rm -f "$server" "$client" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM
umask 077
cp "$new" "$tmp/new"
cp "$old" "$tmp/old"
for peer in s c; do
    openssl genpkey -algorithm X25519 -out "$tmp/$peer.pem"
    openssl pkey -in "$tmp/$peer.pem" -outform DER | tail -c 32 > "$tmp/$peer.private"
    openssl pkey -in "$tmp/$peer.pem" -pubout -outform DER | tail -c 32 > "$tmp/$peer.public"
done
openssl rand 32 > "$tmp/psk"
docker network create --internal "$name" >/dev/null
for side in "$server" "$client"; do
    docker run -d --name "$side" --network "$name" --cap-add NET_ADMIN --device /dev/net/tun \
        --mount "type=bind,source=$tmp,target=/test" "$image" sleep 3600 >/dev/null
    docker exec "$side" ip tuntap add dev fec0 mode tun
    docker exec "$side" ip link set fec0 mtu 1340 up
done
docker exec "$server" ip addr add 10.91.0.1/24 dev fec0
docker exec "$client" ip addr add 10.91.0.2/24 dev fec0
server_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")

# command ROLE KIND CIPHER OBFS: the command line for an end. KIND: old, psk or derived.
command() {
    if [ "$1" = s ]; then other=c; else other=s; fi
    if [ "$2" = old ]; then
        set -- "$1" "$3" "$([ "$4" = on ] && echo "-k -" || true)"
        common="/test/old -tun fec0 -maxpkt 1340 -f 20:10 -tun-private-key /test/$1.private -tun-peer-key /test/$other.public -tun-auth-keyfile /test/psk -tun-auth-alg $2 $3"
        if [ "$1" = s ]; then
            echo "$common -s -l :41000 -tun-allow-src 10.91.0.2/32"
        else
            echo "$common -c -l :0 -r $server_ip:41000"
        fi
        return
    fi
    psk=derived
    [ "$2" = derived ] || psk=file:/test/psk
    common="/test/new -f 20:10 -o private-key=file:/test/$1.private -o peer-key=file:/test/$other.public -o psk=$psk -o cipher=$3 $([ "$4" = on ] || echo "-o obfs=off")"
    if [ "$1" = s ]; then
        echo "$common -s -o tun-allow=10.91.0.2/32 tun:fec0 :41000"
    else
        echo "$common tun:fec0 $server_ip:41000"
    fi
}

failed=0
n=0
# link SERVER CLIENT CIPHER OBFS WANT
link() {
    n=$((n + 1))
    docker exec -d "$server" sh -c "exec $(command s "$1" "$3" "$4") > /test/$n-s.log 2>&1"
    docker exec -d "$client" sh -c "exec $(command c "$2" "$3" "$4") > /test/$n-c.log 2>&1"
    sleep 2
    got=down
    docker exec "$client" ping -I 10.91.0.2 -c 5 -i 0.2 -W 1 10.91.0.1 >/dev/null 2>&1 && got=up
    # "down" counts only if both ends run.
    for side in "$server" "$client"; do
        docker exec "$side" pkill -TERM '^(new|old)$' || got="not running"
    done
    sleep 0.5
    verdict=ok
    if [ "$got" != "$5" ]; then
        verdict=FAIL
        failed=1
        cat "$tmp/$n-s.log" "$tmp/$n-c.log"
    fi
    echo "$verdict: server $1, client $2, $3, obfs $4: $got"
}
for obfs in on off; do
    for cipher in gmac gcm poly1305 chacha20poly1305; do
        link psk old "$cipher" "$obfs" up
        link old psk "$cipher" "$obfs" up
        link derived derived "$cipher" "$obfs" up
        link psk psk "$cipher" "$obfs" up
    done
    link derived psk gcm "$obfs" down
    link psk derived gcm "$obfs" down
    link derived old gcm "$obfs" down
    link old derived gcm "$obfs" down
done
exit $failed
