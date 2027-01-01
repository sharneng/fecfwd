# fecfwd

A lean forward-error-correction (FEC) forwarder for UDP tunnels such as WireGuard over lossy links, with an optional native Linux IP tunnel. It does the same job as [UDPspeeder](https://github.com/wangyu-/UDPspeeder) in mode 1, with about a third of the CPU per Mbit/s.

**Status: in use.** Since 2026-12-06 it carries a live WireGuard tunnel between a GL-MT5000 (client) and an x86_64 hub (server), with obfuscation. It isn't wire-compatible with UDPspeeder.

## Use

```
fecfwd [-s] [options] LOCAL WIRE
```

fecfwd has two ends. `LOCAL` carries plain packets, to a local UDP program such as WireGuard or to a TUN device. `WIRE` carries FEC packets to the other fecfwd. `-s` makes it the server, which listens on `WIRE`; without it, it is a client and `WIRE` is the server's address.

```sh
# server (e.g. the hub): clients reach UDP FEC_PORT, WireGuard listens on 51820
fecfwd -s -f 20:10 udp:127.0.0.1:51820 :FEC_PORT

# client (e.g. the router on the lossy side): WireGuard's peer endpoint is 127.0.0.1:LOCAL_PORT,
# WG_PORT is WireGuard's own ListenPort
fecfwd -f 20:1 -o local-endpoint=127.0.0.1:WG_PORT udp:127.0.0.1:LOCAL_PORT HUB_IP:FEC_PORT
```

`-f K:M` is what *this end* adds to what it sends: M parity packets for every K data packets (K >= 2). Put the heavy ratio on the end that sends into the lossy direction.

**Both ends need fecfwd v0.4.0 or later.** Versions up to v0.4.1 have other options, see [Moving from v0.4.1 or older](#moving-from-v041-or-older).

## Settings

### Command line

| Setup | Command |
|---|---|
| UDP client | `fecfwd udp:127.0.0.1:4000 hub:41001` |
| UDP server | `fecfwd -s udp:127.0.0.1:51820 :41001` |
| TUN client | `fecfwd -config hub1.conf tun:fec-hub1 hub:41000` |
| TUN client, address from a file | `fecfwd -config hub1.conf tun:fec-hub1 file:/run/fecfwd/hub1.wire` |
| TUN server | `fecfwd -s -config spoke1.conf tun:fec-spoke1 :41000` |

- `LOCAL` is `udp:HOST:PORT` (where a client listens for the local program, where a server sends to it) or `tun:DEVICE`.
- `WIRE` is `HOST:PORT`, or on a server `:PORT` or `ADDRESS:PORT`. A client also takes `file:PATH` with an absolute path: a file with one line `HOST:PORT`, read once at startup. The log and the status file show the address in use.
- At startup, the log also has the settings that must be the same at both ends: `mtu`, `obfs` and, with `tun:`, `cipher`. If they differ, the link may just stay silent, so compare both logs.
- Ports are numbers. Names such as `:domain` are errors.
- Options can stand before or after the two arguments.

| Option | Purpose |
|---|---|
| `-s` | Server |
| `-config FILE` | Read settings from a file |
| `-check` | Check the settings, print them with where each came from, and exit with 0 or 1. Give it the same arguments as the real command. It opens no sockets and never shows a secret |
| `-f FEC` | Same as `-o fec=FEC` |
| `-log-interval TIME` | Same as `-o log-interval=TIME` |
| `-o KEY=VALUE` | Set any key of the config file; can be repeated |
| `-debug NAME[=VALUE],...` | Test and diagnostic switches, below |
| `-h` | Help, with all keys and their defaults |

The command line comes before the file, and the file before the default. If the command line sets a key twice, the last one counts.

### Config file

One file per process, one `key = value` per line. For example, a TUN server:

```
private-key  = file:/etc/fecfwd/spoke1.key
peer-key     = <the spoke's public key, base64>
psk          = file:/etc/fecfwd/spoke1.psk
cipher       = gcm
mtu          = 1492
tun-allow    = 10.0.0.2/32
fec          = 20:0:25
target       = 1!
gso          = 64/
log-interval = 10m
status-file  = /run/fecfwd/spoke1.status
```

- `#` starts a comment at the start of a line or after a space, so `a#b` is a value. An `obfs` key can't have a comment behind it; if the `#` is part of the key, use `file:PATH`.
- An unknown key, or one set twice, is an error. So are `LOCAL`, `WIRE`, `-s` and the debug switches: they are only on the command line.
- The file must be readable by the service. If it has a secret in it, only the service should be able to read it: fecfwd warns if everyone can.

Everyday keys:

| Key | Meaning | Default |
|---|---|---|
| `fec` | Parity this end sends: `K:M`, or `K:MIN:MAX` to adapt it to the measured loss, see [Adaptive FEC](#adaptive-fec-fec--kminmax) | `20:10` |
| `target` | With `K:MIN:MAX`, the data lost after repair, in %: `1!` for at most 1 %, `1` for 1 % on average | `0.1!` |
| `private-key`, `peer-key`, `psk` | This end's X25519 private key, the other end's public key, and a secret that both ends share. Base64 as WireGuard's, or `file:PATH` with that text or 32 raw bytes. `psk = derived` calculates the secret from the other two keys, see [below](#psk-a-separate-secret-or-derived). Needed with `tun:`, not available with `udp:` | none |
| `cipher` | `gmac` or `poly1305` authenticate, `gcm` and `chacha20poly1305` also encrypt. The same at both ends | `gmac` |
| `tun-allow` | Source prefixes allowed inside the tunnel, separated by commas. Required on a TUN server | all, on a client |
| `mtu` | The WAN path's MTU, the same at both ends, see below | 1500 with `tun:`, not set with `udp:` |
| `obfs` | Hides the packet format: `off`, a key, or `file:PATH`. The same at both ends, see [Obfuscation](#obfuscation-obfs) | derived from `psk`; `off` with `udp:` |
| `gso` | `TX/RX`, the most packets per segmentation group, 2 to 64: TX towards `WIRE`, RX towards `LOCAL` | `1/1`, off |
| `pipeline` | `TX/RX`, stages 1 to 3: TX encodes, RX decodes | `1/1`, off |
| `log-interval` | How often to log a summary line, e.g. `10m` | `off` |
| `status-file` | A file for other programs with the current counters, rewritten every 100 ms | `off` |
| `trace` | `LEG:DIR`: write per-packet traces into DIR. The same LEG at both ends | `off` |

Advanced keys:

| Key | Meaning | Default |
|---|---|---|
| `short-target` | The share of short blocks that may fail, in %, at most or on average as `target` says; or `off` | the number in `target` |
| `short-min` | The fewest parity packets for a short block that gets any | 2 with `K:MIN:MAX`, else 0 |
| `block-timeout` | Send a partly filled block after this long | `4ms` |
| `pace` | `RATE:DELAY[:BURST]`, e.g. `500M:100ms`: space the packets towards `WIRE` | `off` |
| `trace-buf`, `trace-min-free` | Memory for trace buffers; the free disk space below which tracing stops | `2MiB`, `1GiB` |
| `sockbuf` | Socket buffers, each way. Linux caps them at `net.core.rmem_max` and `wmem_max` without an error, so fecfwd logs a warning with the size it got | `4MiB` |
| `local-endpoint` | UDP client: the local program's address, see below | the last local sender |
| `max-sessions` | UDP server: `TOTAL[:PER-IP]` sessions, TOTAL at most 1024 | `32:8` |

- **Sizes** take `KiB`, `MiB` or `GiB`; a plain number is bytes. The rate in `pace` is in bit/s with `k`, `M` or `G`.
- **`gso` and `pipeline`** need the slash, and an empty side is 1: `/2` is `1/2`.
- **Secrets on the command line** can be seen by everyone (`ps`), so `-o` takes `private-key`, `psk` and an `obfs` key only as `file:PATH`.
- **No message shows what was given,** only the place and the reason, because a key can end up in the wrong place. One limit: `-check` shows other values, so a secret that isn't base64 and is a valid value for the key, such as a file name, is shown.
- **With fixed parity (`K:M`)** `target` and `short-target` have no effect. If they are set, fecfwd logs a warning.

**`mtu`** gives the largest packet that `LOCAL` can carry, and `-check` prints it. Larger packets are dropped and counted.

| `LOCAL` | Largest packet | With `obfs` |
|---|---|---|
| `tun:`, the device's MTU | `mtu` − 78 | `mtu` − 96 |
| `udp:`, the UDP payload | `mtu` − 38 | `mtu` − 56 |
| `udp:` without `mtu` | 1500 | 1500 |

For WireGuard over `udp:`, its own MTU can be at most 32 less than the payload. Without `mtu`, the largest payloads may be fragmented on a WAN with an MTU of 1500.

**What the start fixes and what it doesn't.** Every wrong setting stops fecfwd with exit status 1 and a message. These don't stop it: a kernel without segmentation offload (`gso` is logged, and packets go out one by one), a socket buffer that Linux capped, and a status file that can't be written.

**Signals.** SIGHUP reloads the config file, see below. SIGTERM and SIGINT end fecfwd. SIGUSR1 is only logged, as "not supported yet".

### Four complete examples

Two links, each with both ends. The paths and addresses are examples. `fecfwd -check` with the same arguments checks each one.

**WireGuard over UDP, server.** WireGuard listens on port 51820, the clients' fecfwd on the WAN reach port 41001. `/etc/fecfwd/wg.conf`:

```
fec          = 20:0:10
target       = 1!
obfs         = file:/etc/fecfwd/obfs.key
mtu          = 1492
log-interval = 10m
```

```sh
fecfwd -s -config /etc/fecfwd/wg.conf udp:127.0.0.1:51820 :41001
```

**WireGuard over UDP, client.** WireGuard's `Endpoint` is 127.0.0.1:4000, and its own `ListenPort` is 51820. `/etc/fecfwd/wg.conf`:

```
fec            = 20:1
obfs           = file:/etc/fecfwd/obfs.key
mtu            = 1492
local-endpoint = 127.0.0.1:51820
log-interval   = 10m
```

```sh
fecfwd -config /etc/fecfwd/wg.conf udp:127.0.0.1:4000 192.0.2.10:41001
```

With `mtu = 1492` and `obfs`, WireGuard's MTU can be at most 1404.

**TUN link, server.** One process and one port for each spoke. `/etc/fecfwd/spoke1.conf`:

```
private-key  = file:/etc/fecfwd/hub.private
peer-key     = file:/etc/fecfwd/spoke1.public
psk          = file:/etc/fecfwd/spoke1.psk
cipher       = gcm
tun-allow    = 10.91.0.2/32
mtu          = 1492
fec          = 20:0:10
target       = 1!
gso          = 64/
log-interval = 10m
```

```sh
fecfwd -s -config /etc/fecfwd/spoke1.conf tun:fec-spoke1 :41000
```

**TUN link, client.** `/etc/fecfwd/hub.conf`:

```
private-key  = file:/etc/fecfwd/spoke1.private
peer-key     = file:/etc/fecfwd/hub.public
psk          = file:/etc/fecfwd/spoke1.psk
cipher       = gcm
mtu          = 1492
fec          = 20:0
pipeline     = /2
log-interval = 10m
```

```sh
fecfwd -config /etc/fecfwd/hub.conf tun:fec-hub 192.0.2.10:41000
```

With `mtu = 1492` and `obfs`, the TUN devices' MTU is at most 1396. [Native Linux IP tunnel](#native-linux-ip-tunnel-issue-50) shows how to make the keys and the devices.

### Live reload: SIGHUP

On SIGHUP fecfwd reads the config file and the key files again and takes the changes while traffic goes on (issue #95). Sessions stay.

- **Live:** `fec` MIN and MAX, also between fixed and adaptive; `target`, `short-target`, `short-min`, `block-timeout`, `log-interval`, `tun-allow`, `pace` and `max-sessions`.
- **Only with a restart:** K in `fec` and every other key. For `private-key`, `peer-key`, `psk` and `obfs` that is also another content of the key file, or another path, even if that file has the same key.
- **All or nothing.** If something is wrong, or a change needs a restart, nothing changes and the log says why. Otherwise one line lists each change, e.g. `reload: fec 20:0:20 -> 20:0:25`.
- **The command line still wins.** The line warns about a changed key that has no effect because of it.
- `LOCAL`, `WIRE` and `-s` stay, and a `WIRE` file isn't read again. Both ends can be reloaded in any order: no live key must match at the other end.

**Write a new file and rename it over the old one** (`mv new.conf fecfwd.conf`). If an editor writes in place, fecfwd could read half of the file, and can't always tell. `fecfwd -check` with the same arguments checks the new file first, but doesn't know what needs a restart.

**With systemd,** the service's user must be able to read the config file at every reload, not only at the start. So don't pass the config file as a credential (`LoadCredential=`): that is normally a copy made at the start, and a reload wouldn't see your edits. Key files can be credentials, because a changed key needs a restart anyway.

When the changes apply:

- **`fec`, `target`, `short-target`, `short-min`, `block-timeout`:** from each sender's next block. The measured loss is kept. What adaptive parity has learned to correct is kept within the new limits, but starts again with a new `target`. From fixed to adaptive, parity starts halfway between MIN and MAX.
- **`pace`:** before the next send. Queued packets stay in order, and those over the new limits go out at once; with `off`, that is the whole queue.
- **`max-sessions`:** a lower limit closes no session. New clients wait until enough are gone.
- **`tun-allow`:** from the next batch of received packets.
- **A trace** goes on in new files if a setting in its header changed, see [Packet traces](#packet-traces-trace--legdir). If those can't be created, the reload is refused.

**Debug switches** can change or go away in any version:

| Switch | What it does |
|---|---|
| `drop=SHARE` | Drops this share of the received FEC packets, for tests; the summary line then shows `testdrop`, the count |
| `pipe-prof` | Adds per-stage times of the pipeline to the summary line |
| `pace-obs` | Adds pacer observations to the summary line and the trace; needs `pace` |
| `pprof=ADDRESS` | Serves Go's profiler, only in builds with `-tags pprof` |

### Moving from v0.4.1 or older

The old options are gone. Each gives an error that names its replacement. The wire format is the same, so one end can move alone, if the other has v0.4.0 or later and both have the same keys, cipher, `obfs` and MTU. The [release notes of v0.5.0](docs/releases/v0.5.0.md#moving-a-host) have all the steps for a host, with examples, and what else changes: services, file permissions, scripts and readers of the status file.

| Old | New |
|---|---|
| `-c -l ADDR -r HOST:PORT` | `udp:ADDR HOST:PORT` |
| `-s -l :PORT -r ADDR` | `-s udp:ADDR :PORT` |
| `-c -tun DEV -l :0 -r HOST:PORT` | `tun:DEV HOST:PORT` |
| `-s -tun DEV -l :PORT` | `-s tun:DEV :PORT` |
| `-target N` without `-steer` | `target = N!` |
| `-target N -steer` | `target = N` |
| `-shorteps N`, or without it and `-f K:MIN:MAX` | `short-target = N`, `short-target = off` |
| `-minpar N`, `-timeout T` | `short-min = N`, `block-timeout = T` |
| `-maxpkt N` without `-tun` | `mtu` = N + 38, or N + 56 with `obfs` |
| `-tun-path-mtu N` | `mtu = N` |
| `-maxpkt N` with `-tun` | leave it out if the devices fit; for the same limit, `mtu` = N + 78, or N + 96 with `obfs` |
| `-k KEY`, `-kfile PATH` | `obfs = KEY`, `obfs = file:PATH` |
| TUN with `-k -` | leave `obfs` out |
| TUN without `-k` | `obfs = off`; or leave it out at both ends and lower the devices' MTU by 18 first |
| `-tun-private-key F`, `-tun-peer-key F`, `-tun-auth-keyfile F` | `private-key`, `peer-key`, `psk` = `file:F` |
| `-tun-auth-alg A`, `-tun-allow-src P` | `cipher = A`, `tun-allow = P` |
| `-wire-gso`, `-gso`, or both | `gso = 64/`, `gso = /64`, `gso = 64/64`; with `-gso-limit N`, N instead of 64 |
| `-pipeline-tx N`, `-pipeline N` | `pipeline = N/`, `pipeline = /N` |
| `-pace R -pace-delay D -pace-burst B` | `pace = R:D:B` |
| `-stats T`, `-status FILE` | `log-interval = T`, `status-file = FILE` |
| `-trace DIR -trace-leg LEG` | `trace = LEG:DIR` |
| `-trace-buf N`, `-trace-min-free N` | `trace-buf = N`, `trace-min-free = N` |
| `-local-peer ADDR`, `-rcvbuf N` | `local-endpoint = ADDR`, `sockbuf = N` |
| `-max-sessions N -max-sessions-per-ip M` | `max-sessions = N:M` |
| `-drop`, `-pace-obs`, `-pipe-prof`, `-pprof` | `-debug drop=...`, `pace-obs`, `pipe-prof`, `pprof=...` |

These differ on purpose, so a converted command isn't the same in every detail:

- **Defaults:** `short-target` is on with `K:MIN:MAX`, and `obfs` is on with `tun:`.
- **`pace`** has no size limit of its own for the queue (`-pace-max`): it follows from the rate, the delay and the burst. The delay is required and at most 300 ms.
- **`max-sessions`** also gives the burst of new sessions (the total) and the memory for repair (1 MiB per session, at least 32 MiB); `-session-burst` and `-server-rx-bytes` are gone, and so is `-session-rate`, which is 4 per second. `max-sessions = 4` alone also lowers the limit per address to 4.
- **Loss reports** need no options. `-report-target`, `-report-classes` and `-peer-max` have no replacement: each end learns the other's K and max from its reports. `-peer-max 0`, which reported all loss, is gone too.
- **A TUN client** always takes a free port on all addresses. `-l` with an address or a port has no replacement.
- **`trace`** needs the leg's name, which was the host's name by default.
- **Removed without a replacement:** `-tun-unsafe`, `-tun-wire-trace` and `-tun-wire-trace-max`. `trace` has most of what the wire trace had.
- **The status file** never stops fecfwd, so `-status-optional` is gone, and `-debug pace-obs` adds nothing to it.
- **`gso` towards `LOCAL`** no longer stops fecfwd on a kernel without it.

To see what a script still has to change, run the new version with its old options: it lists all of them at once.

## Details

### The summary line

With `log-interval`, fecfwd logs one line with its counters at that interval. It is for people: the text can change in any version. Programs should read the [status file](#status-file-status-file).

It counts `oversize` datagrams dropped (payloads over the largest packet, and wire packets longer than the largest valid one), and also has the decoder's counters (`delivered`, `rebuilt`, `dups`, `stale`, `bad`; on a server summed over all sessions, including closed ones, plus the live `sessions` count) and the runtime's memory figures. `rebuilt / (delivered + rebuilt)` is the share of packets FEC repaired. After `|`, `wire` gives the loss of the direction this end receives, accounted per block once it is 64 blocks old: `expected` shards (data + parity), `lost`, `late` (arrived after their block was accounted as lost: subtract them), `unrecovered` (data lost and not rebuilt), and `reports` received from the peer. After the next `|`, failed sends on all sockets (issue #16): `send-errors`, errors a send call returned, with their classes (`nobufs`, `refused`, `unreach`, `perm`, `other`, only those seen); `partial-batches`, `sendmmsg` calls that sent a prefix and returned the short count (Linux discards their cause, so they have no class; the rest is sent again); `send-abandoned`, packets given up on (traced as `send-failed`); and `errqueue`, ICMP errors drained from the FEC socket's error queue. A failed attempt whose retry succeeds is not abandoned. Drops later than the send call (the NIC, the hypervisor, the path) aren't here, and the qdisc's own counters (`tc -s qdisc`, the kernel's UDP `SndbufErrors`) stay the ground truth for fq drops.

A status file that can't be written shows at the end of the line as `| status-file: can't write`, until a write succeeds.

### Local return address: `local-endpoint`

For UDP clients, `local-endpoint = HOST:PORT` fixes the local return destination and accepts local datagrams only from that IPv4 address and source port. Configure it with WireGuard's stable local `ListenPort` and source IP. The destination is available as soon as the client starts. The summary line reports `local-src-rejected` datagrams refused by the local source policy. Without it, the client learns the return address from the latest valid local UDP datagram. Do that only with an isolated or access-controlled listener that unrelated processes cannot send to (for example, a dedicated network namespace). A loopback bind alone permits other local processes in the same namespace to send to the listener. The TUN path uses its configured device and peer.

### Session limits: `max-sessions`

The UDP server admits at most TOTAL sessions (default 32) and PER-IP (default 8, at most TOTAL) per source IPv4 address, including sessions whose encoder is closing. Existing sessions continue forwarding when a limit is reached; reconnects using a new source port can be admitted once capacity becomes available. Set the limits for the number of clients sharing an address and the host's memory and socket capacity. Two more limits follow:

- **Memory for repair:** 1 MiB per allowed session, at least 32 MiB, bounds the packet buffers retained for FEC across all sessions. Received data is still forwarded if this budget is exhausted. The summary line reports `rx-limited N (evict E skip S)`, on clients too: blocks whose repair a receive buffer limit (this one, or each decoder's own) stopped, once per block, either because a packet of the block could not be kept (`evict`) or because its missing shards did not fit (`skip`). Their data that arrives is still forwarded; what wasn't repaired shows in `unrecovered` as before. On legitimate traffic it should stay 0.
- **New sessions:** 4 attempts per second, with TOTAL initial and replenishable credits. Failed socket opens consume credit; existing sessions bypass this budget.

The summary line reports `session-limited` for requests skipped at the concurrent-session limits, and `session-rate-limited` for requests skipped at the allocation-attempt limit.

### Native Linux IP tunnel (issue #50)

`tun:DEVICE` as `LOCAL` forwards IPv4 packets directly between a pair of Linux TUN interfaces over FEC. The hub runs one process and uses one UDP listen port and a separate TUN interface per spoke. The spoke initiates the session to the known hub address, including through CGNAT. The spoke takes a new local port at each start; the hub learns its authenticated endpoint.

**Configuration.** Generate one key pair per endpoint and one random PSK per link, with WireGuard's tool:

```sh
umask 077
wg genkey > tun.private              # on each endpoint
wg pubkey < tun.private > tun.public
wg genpsk > tun.psk                  # once per link, copy securely to the other endpoint
```

A key file can also hold the 32 raw bytes, as the old options needed. For example, with OpenSSL: `openssl genpkey -algorithm X25519 -out tun.pem`, then `openssl pkey -in tun.pem -outform DER | tail -c 32 > tun.private`, the same with `-pubout` for the public key, and `openssl rand 32 > tun.psk`.

Exchange public keys and securely provision the PSK, or choose [`psk = derived`](#psk-a-separate-secret-or-derived). Keep private keys and PSKs readable only by the service account. The public key can stand in the config file itself. The commands below use example tunnel addresses and a 1500-byte IPv4 WAN path MTU. Run as an account with access to the configured TUN device.

```sh
# Hub:
ip tuntap add dev fec-spoke mode tun
ip addr add 10.91.0.1/30 dev fec-spoke
ip link set fec-spoke mtu 1404 up
cat > spoke.conf <<END
private-key = file:/etc/fecfwd/hub.private
peer-key    = file:/etc/fecfwd/spoke.public
psk         = file:/etc/fecfwd/tun.psk
tun-allow   = 10.91.0.2/32
fec         = 20:10
gso         = 64/
END
fecfwd -s -config spoke.conf tun:fec-spoke :41000

# Spoke:
ip tuntap add dev fec-hub mode tun
ip addr add 10.91.0.2/30 dev fec-hub
ip link set fec-hub mtu 1404 up
cat > hub.conf <<END
private-key = file:/etc/fecfwd/spoke.private
peer-key    = file:/etc/fecfwd/hub.public
psk         = file:/etc/fecfwd/tun.psk
fec         = 20:0
pipeline    = /2
gso         = 64/
END
fecfwd -config hub.conf tun:fec-hub HUB_IP:41000
```

Use the same protection mode at both ends. The default `cipher = gmac` authenticates all data, parity and reports while leaving their contents visible on the path. Set `cipher = gcm` on both ends to encrypt and authenticate the complete inner FEC datagram with AES-256-GCM. `poly1305` and `chacha20poly1305` are the same two choices with ChaCha20-Poly1305, for CPUs without AES instructions (see below). All modes add the same 40 bytes and expose packet sizes and timing.

**Which mode for which CPU (issue #76).** The slower end decides, as both use the same mode.

| CPU of the slower end | Authenticated plaintext | Encrypted |
|---|---|---|
| With AES and carry-less multiply instructions (x86-64 with AES-NI, ARMv8 with `aes` and `pmull`) | `gmac` (default) | `gcm` |
| Without (e.g. MIPS routers such as the MT7621) | `poly1305` | `chacha20poly1305` |

`grep -m1 -wo aes /proc/cpuinfo` prints `aes` on a CPU with the instructions. On an MT7621 router (MIPS 1004Kc), six TCP downloads through the tunnel over a nearly loss-free path reached 43–45 Mbit/s with `poly1305`, 32 with `chacha20poly1305` and 9 with `gmac`; with `pipeline = /2`, 46–64 and 40–41 for the first two. Near its limit the router drops packets, pipeline or not, so measure on your own path. On 32-bit targets fecfwd uses its own ChaCha20-Poly1305 (`internal/chapoly`), written for 32-bit registers in plain Go; elsewhere it uses `golang.org/x/crypto`. The bytes on the wire are the same. An older fecfwd that doesn't have them refuses the two names at startup.

**Obfuscation in TUN mode (`obfs`, issue #52).** It is on by default. Without it, every TUN datagram starts with a fixed signature: `FT01`, the kind and mode bytes, and a session ID that stays the same for the whole session. With it, each datagram is wrapped as in UDP mode (see Obfuscation), outermost: after sealing, at the send call. Its 24-byte TUN header (prefix, session ID, counter) is exactly the masked span, so none of it is fixed. The receiver unmasks, then checks the tag: authentication is unchanged, and the mask only hides fixed bytes. The Noise initiation and response and the keepalives are wrapped the same way, with random padding, so the handshakes' fixed sizes vary too. The default key is derived from the link's preshared key (HMAC-SHA256 of the PSK, domain-separated from the Noise and admission keys), so no second secret is needed; a key given with `obfs` is used as it is. Both ends need the same setting: unlike UDP mode's per-run padding, turning it on or off changes TUN's wire format. It costs up to 18 bytes per datagram, so the device's MTU is 18 less than with `obfs = off`. With `gso` towards `WIRE`, the padding is chosen per run, as in UDP mode. `pace` and the status file charge 40 + 18 bytes per packet; `trace` records the actual padding (fectrace adds the fixed 40 bytes).

The largest inner packet is `mtu` (default 1500) minus 28 bytes for IPv4/UDP, 10 for the largest FEC header, 40 for authenticated framing and 18 for `obfs`: 1404 bytes, or 1422 with `obfs = off`. The ordinary TUN interface must be up with an MTU of at most that. `-check` prints it, and compares it with the device's if the device exists. Set `mtu` to the same value at both ends and lower it for a smaller WAN MTU (e.g. PPPoE: 1492 at both ends, with an interface MTU of at most 1396). Clamp TCP MSS to the selected route MTU when needed. IPv6 and malformed/truncated IP packets are dropped; path MTU is configured, with no automatic discovery or fragmentation in fecfwd. TUN uses ordinary packet read/write, with no VNET_HDR/offloads enabled. Choose queue lengths based on loaded latency and drops.

**Routing and hub isolation.** The example creates only a point-to-point link. To carry Internet traffic, configure forwarding and NAT on the hub, SNAT spoke egress to the assigned TUN address and route only Internet destinations into TUN, retaining a direct WAN route to the hub UDP endpoint. The hub requires an explicit `tun-allow` list of IPv4 prefixes for decoded traffic, including recovered packets. Restrict it to the assigned spoke IP. The spoke may optionally restrict sources too. Install the hub firewall before enabling forwarding: block TUN access to hub services, private/local destinations and other peers, and allow only the intended public-WAN egress and established return traffic. Limit incoming UDP access as appropriate. Keep private-LAN connectivity on a separate route/tunnel. Interface addresses, firewall, shaping, health checks, port hopping and failover remain the routing service's responsibility.

**Compatibility and measurement.** Both TUN directions use the normal fixed or adaptive FEC, short blocks and feedback. `pipeline` works on either peer in both directions; its TX side requires unpaced operation with `trace` off. Pacing and `-debug pace-obs` work with inline TX, and `trace` records the fixed 40-byte wire overhead for fectrace (and, with `obfs`, each packet's padding). `gso` towards `WIRE` groups runs of equal-size wire datagrams (before the kernel segments them), with the existing partial-send accounting and fallback. It can be used in UDP mode too, with or without `obfs` (see Obfuscation). The RX side of `gso` is for local UDP delivery to WireGuard, so TUN refuses it.

The summary line includes rejected IP packets, authentication and replay rejection reasons, initiation Noise reads, cheap replay rejections and rate-limited attempts, accepted reordered packets and deepest accepted lag, confirmed sessions and endpoint migrations. `wiretx` and `wirerx` count protected data/parity/report datagrams successfully submitted to the kernel and accepted after authentication, respectively, with IPv4/UDP bytes. Control byte counts are separate (sent successfully and received control-shaped packets); control packet counts include attempts. The existing status wire bytes and pacing charge remain data/parity offered bytes including IP/UDP and protection overhead.

#### `psk`: a separate secret, or `derived`

With `psk = derived` at both ends there is no third secret to make and copy. Each end calculates the same `psk` from its private key and the other end's public key when it starts, and uses it wherever a separate one is used: in the handshake, for the tag on the first packets, and for the default `obfs` key. A separate `psk` (`wg genpsk`) is the stronger choice:

- **If only a private key leaks,** a separate `psk` still protects. If the whole machine is read, assume that both are lost.
- **If X25519 is broken later,** a separate `psk` can protect traffic that was recorded before, as long as the `psk` stays secret and the cipher holds. That goes only for the ciphers that encrypt, `gcm` and `chacha20poly1305`, and not for the first handshake message.
- **`derived` gives up both.** Whoever gets either end's private key, or breaks X25519, can calculate the `psk`. But if a private key leaks later, sessions that have ended stay protected with `gcm` and `chacha20poly1305`, apart from the first handshake message, because each session also uses fresh keys.

`gmac` and `poly1305` don't encrypt, whatever the `psk` is, and `obfs` only hides the look of the traffic.

`derived` is always a choice: a `psk` that is left out, wrong or can't be read stops fecfwd. Both ends must use `derived`, or both the same separate `psk`. They don't tell each other which one they use; each logs its own at the start (`psk set` or `psk derived`). If it doesn't match, the link stays silent, as with a wrong address or a blocked port. Changing it needs a restart.

The calculation is `psk = HKDF-SHA256(secret = X25519(own private key, peer public key), no salt, info = "fecfwd FT01 derived psk v1" || client public key || server public key, length = 32)`.

#### TUN session and wire protocol v1

Noise IKpsk2 with X25519, AES-GCM and SHA-256 establishes fresh directional transport keys. The prologue binds the version and configured protection mode. The wire header starts with ASCII `FT01`, one-byte kind (1 initiation, 2 response, 3 protected transport), one-byte mode (1 GMAC, 2 GCM, 3 Poly1305, 4 ChaCha20-Poly1305), and two zero reserved bytes. Handshake messages end in a 16-byte truncated HMAC-SHA256 admission tag. For the initiation only, an eight-byte big-endian Unix-nanosecond timestamp follows the kind prefix and precedes the Noise message; this MAC-authenticated timestamp permits stale initiation rejection before Noise. The independent admission key is HMAC-SHA256 keyed by the link PSK over a protocol label, mode, initiator static public key and responder static public key; the response tag also covers the exact initiation including its tag. Both peers verify this tag before Noise processing or charging the admission budget. The tagged initiation is 144 bytes and the tagged response is 88 bytes. The initiation contains an encrypted copy of the outer timestamp (which must match) and a random nonzero 64-bit process instance ID. The response contains an encrypted random nonzero 64-bit session ID and the responder process instance ID. Both integers are big-endian. The response proves possession of the responder static key and PSK. On the responder the first authenticated transport frame (including an empty keepalive) confirms the pending keys before they replace an established session. An authenticated initiation alone does not change the active keys or endpoint.

Each protected datagram contains the eight-byte prefix, eight-byte session ID, eight-byte counter and complete FEC datagram, followed by the 16-byte authentication tag. Modes 1 and 2 use AES-256-GCM, modes 3 and 4 the RFC 8439 ChaCha20-Poly1305 AEAD. In the encrypting modes (2 and 4) the FEC datagram is ciphertext and the 24-byte header is associated data. In the others (1 and 3) the header and plaintext FEC datagram form the associated data with empty encrypted plaintext. The nonce is four zero bytes and the big-endian counter; Poly1305's one-time key comes from ChaCha20 block 0 of that nonce, so it is fresh for each packet. Separate fresh Noise directional keys and mode-bound handshakes prevent cross-direction, cross-mode and restart nonce reuse. Counters start at one and are reserved immediately before actual send calls, including retries, with a shared allocator across data/parity, reports and keepalives. Each receive key has its own 32,768-bit (4 KiB) replay window. Sequence bounds, old packets and duplicate counters are checked cheaply, then the tag is verified before advancing replay state or delivering a packet.

The initiator retransmits an identical handshake every two seconds for up to 20 seconds, then uses a fresh ephemeral. The responder verifies the admission MAC, then rejects timestamps at or below the confirmed or pending timestamp and keeps a bounded FIFO of the last 256 processed admission tags across expiry. Eligible Noise reads are limited to four per second, including failed reads. Invalid MACs and stale or cached replays do not charge the limit. When a candidate arrives inside the limit, the responder retains only the MAC-verified initiation with the highest timestamp. The next available slot processes that candidate, on packet arrival or the 250 ms control ticker. This preserves the work bound and lets a newer initiation reconnect after a hub restart despite a stream of older captures. Replayed packets cannot displace a newer waiting candidate. The responder keeps only one pending response and retransmits it on a duplicate of that initiation before the replay checks. Confirmed initiation timestamps are monotonic while a session is live; expired pending attempts cannot permanently advance this watermark. If a client restarts after its clock moves backward, it may have to wait for the hub's current key to expire. Either restart derives fresh keys. Both peers send empty authenticated keepalives at five-second intervals. The initiator rekeys at two minutes, when either counter reaches 2^30, or after 15 seconds without authenticated receive traffic. The hard key lifetime is four minutes and no send can exceed 2^32-1 counters. Old confirmed keys overlap for at most 20 seconds within the hard lifetime if the peer process instance is unchanged. A new peer instance retires old keys immediately and clears the FEC block state while retaining cumulative counters. Old or reordered packets cannot move the endpoint; only a new-high authenticated counter under the current session can do so. The initiator returns to its configured rendezvous when the current endpoint is unresponsive.

Run the isolated Linux integration with `bench/tun-loopback.sh LINUX_BINARY IMAGE` (image requires iproute2, Python and ping; see script). `bench/psk-links.sh NEW OLD IMAGE` links ends with each kind of `psk`, also with v0.4.1. The `mixed` scenario of `bench/ab.sh` checks that two versions work together. The production path benchmarks, TUN offload investigation and homenet deployment remain separate acceptance steps in issue #50.

### Pacing: `pace`

`pace = 500M:100ms` spaces the FEC packets an encode loop sends at a ceiling of 500 Mbit/s (`k`, `M`, `G` suffixes; issue #24). Without it, a read batch's data packets and a block's parity leave back to back at line rate. A vCPU that stalls and then reads its backlog sends bursts of up to ~2 Gbit/s over 10 ms, even behind a 300M shaper. With it, packets wait in a queue in fecfwd and leave through a token bucket at the ceiling, with a third part, the burst, as credit (`500M:100ms:128KiB`; default 16 KiB). Default off.

- **Choosing the rate.** Set it to what the path downstream takes: the rate of the shaper in front of WireGuard, plus room for parity (adaptive FEC can roughly double the rate at peaks), below the bottleneck link. Packets are charged as IPv4 packets: inner length, plus the largest overhead of `obfs` (18 bytes), plus 28 bytes of IPv4/UDP headers.
- **The ceiling is per encode loop, not per link.** Each client, and each server session, has its own bucket, so legs that share a bottleneck (two hubs sending to one spoke) can together send the sum of their ceilings. In practice the bursts come from each host's own scheduling, and two hubs rarely burst at once. On the 2026-12-11 hub traces, paced at 500M per hub and merged on the wall clock:
  - Of vsjc's 10 ms bins above 400 Mbit/s (4,757 in the hour), vlax was above 400 Mbit/s too in 22 (0.46%). Above 250 Mbit/s: 86 of 11,739 (0.73%).
  - Over 100 ms bins the two were never both above 400 Mbit/s, and both above 250 Mbit/s in 7 bins of the hour.
  - Those rare coincidences are where the combined peaks come from: 1,008 Mbit/s over 10 ms and 884 over 100 ms. Time with both together above 500 Mbit/s drops from 17.0 s to 3.5 s in the hour (10 ms bins).
  - Splitting the link statically (250M per hub) is worse on this traffic: each hub queues past the delay and escapes thousands of times.
  - So the ceiling is per hub, and a combined or coordinated limit is left for later if needed. `fectrace pace` takes all parts of each stream (rotated parts of one stream are joined and paced as one leg) and, with several streams, reports the legs' combined peaks, and with `-spoke RATE` how long they exceed the shared link.
- **Bounds.** A packet that has waited the delay (at most 300 ms; 100 ms is a good start) leaves at once, above the ceiling. So does what the queue holds beyond rate × delay + burst, the most the pacer can send within the delay. These are *escapes*. They take no credit from later packets, and they are counted. Nothing is dropped. The bounds are targets: a process stalled longer than the delay sends late.
- **Stats.** The summary line gains `pace sent N wait avg/max late N escapes N (age N) excess N pkts N bytes`. `wait` runs from entering the queue to the start of the send call that sends the packet (or gives up on it), so slow send calls and stalls count. `late` counts waits over the delay.
- **Scope.** FEC blocks and the adaptive controller are unchanged; only send times move. Any OS (no qdisc needed).

`fectrace pace TRACE...` replays the packets of TX traces through a pacer per trace. It has flags of its own: `-pace RATE` (default 500M), `-pace-delay`, `-pace-burst` and `-pace-max` (default 8 MiB, as in v0.4.1; for the limit of the key `pace`, give rate × delay + burst in bytes). It charges what the live sender charges, so it makes the same decisions. It reports bytes per 10 ms (fixed bins and a sliding window) before and after, in wire bytes, plus waits to release and escapes. `-limit RATE` sets the rate it counts bins over; it defaults to the ceiling.

#### Pacer observations: `-debug pace-obs`

`-debug pace-obs` (needs `pace`; issue #44) measures where a packet's wait comes from. Default off. It adds to the summary line ` | paceobs released credit N age N size N ... sched-latency(all goroutines) p99 ... max ...`: packets released by reason (credit, age, size), the time a queue was non-empty (backlog) and the credit lost to the burst cap while packets waited (clipped), among others. With `trace` too, each paced TX stream is written as trace format version 2 with its pacer settings in the header, and records every enqueue (ordinal, charge), release (count, escapes), send call (count settled, duration, outcome) and loop phase (wait with its deadline, processing, release, flush, error sleep), at exact ns. Streams without it stay version 1, unchanged.

`fectrace pacelat TRACE...` reads those streams, replays the same pacer over the recorded enqueues as the ideal, and splits each packet's wait W = settle − enqueue into Q (ideal release − enqueue: the pacer's own), L (actual − ideal release: the loop's lateness, signed) and F (settle − release: the send call). It reports late packets (W over the delay) as ideal-, service- or writer-late, release reasons actual against ideal, and where L > 0 fell by loop phase (a wait's part past its read deadline is split out: *oversleep* when the read returned on the deadline, *late-wake* when it returned data, an error or a close; the summary line counts both the same way; a deadline 4.29 s or more away isn't split on either side). Only the verified prefix of a stream is analysed: a gap, suspend, clipped record, missing part or broken invariant (an ordinal or time that goes back, a send call before its packets' release) cuts it, and a packet whose ideal release is at or after the cut is left out. The live and offline late counts are compared only over stats intervals in which exactly one paced loop was registered throughout.

Pacing used to set `SO_MAX_PACING_RATE` and left the spacing to the kernel's `fq` qdisc (issue #16). That is gone. A burst over the cap waited in `fq` up to its `flow_limit`, 100 packets per flow by default, and `fq` dropped the rest. The queue is now in fecfwd, bounded by time and bytes, and nothing is dropped.

On Linux the FEC socket also has `IP_RECVERR`, so a packet the qdisc drops fails its send with `ENOBUFS` (counted, and the packet dropped) instead of vanishing. On an unconnected socket that also queues every ICMP error the socket gets, charged to its receive buffer, and leaves it pending for the next send or receive call: fecfwd drains the queue whenever a call reports one, and sends again a packet whose send failed with an ICMP error class (it was for an earlier packet).

### Receive pipeline: `pipeline = /2`

By default each direction of fecfwd is one goroutine, so it runs on one core at most. The RX side of `pipeline` (issue #46) splits the decode direction, `WIRE` → `LOCAL`, which carries a client's downloads. A UDP server doesn't have it. `3` runs reader (recvmmsg) | decoder | writer (sendmmsg to WireGuard) as three goroutines. `2` runs reader+decoder | writer. Default 1, off. There is still a single ordered decoder, and the wire format, FEC, reports, traces and counters are unchanged. Stages pass whole batches through bounded queues (8 read batches, 16 messages of up to 64 packets). The summary line adds ` | pipe bufs N free N slots-queued N msgs-queued N`. A buffer the decoder lets go of is reused only after the writer has sent every packet that may point into it.

On dhsn (4× Cortex-A53, wired laptop → router, obfs on), it raised the decode direction's saturated throughput from 263–266 to 357–388 Mb/s of UDP (20:0), and TCP from 241–255 to 298–372 Mb/s. `2` matched `3` in throughput, and cost less: at a fixed 200 Mb/s, CPU per packet rose 40% (`3`: 60%). Read → send-call delay p50/p99 went from 0.03/0.23 ms to 0.13/0.92 ms (`3`: 0.96/5.75 ms). At saturation `3` keeps its writer queue full, about 17 ms; `2`, 2.85 ms. So on a router use `2`.

On one core, it gains nothing. In a loopback load test on four arm64 cores (M-series, 20:0, 1300 B; delivered packets/s, 2 runs each), the inline loop reached 0.91M on 4 cores. `/2` reached 1.10–1.12M and `3` 1.07–1.10M; on 1 core all three were at 0.91–0.95M. The pipeline costs latency and CPU. At a fixed 500k packets/s on 4 cores, CPU rose from 58% to 67–68%. Each packet's read → send-call delay went from 14 µs at the median to 229–327 µs (p99 0.8–1.0 ms): the writer sends in large batches and its queue stays near full. `-debug pipe-prof` (test only) locks each stage to a thread and adds to the summary line: per stage, CPU and its time waiting for input, blocked by the next stage, and in I/O; handoff delays; queue high-water marks (batches, messages, bytes, retired buffers); and read → send-call latency p50/p99/max. It doesn't affect throughput evenly: it slowed the inline loop by 6–8% and sped up the pipeline by 7–20%, while adding about 20 points of pipeline CPU.

### Encode pipeline: `pipeline = 2/`

The TX side of `pipeline` (client and server; issue #46) does the same for the encode direction, `LOCAL` → `WIRE`: on a server, every session's downloads to its spoke. `2` runs reader+encoder | writer, `3` reader | encoder | writer. Default 1, off. The encoder (blocks, parity, `short-target`) is unchanged and single-threaded; its writer hands packets off in order to the writing stage, which wraps them (`obfs`) and sends them. A buffer the encoder releases is reused only after the writing stage has sent every packet that may point into it. The status file's counts are measured to the handoff, with the `obfs` overhead charged as inline. A reaped session sends nothing more: what it had queued is dropped.

**Unpaced only.** A pacer in front of the handoff would pace the handoff, not the wire, so a TX side above 1 refuses `pace` until the writing stage owns the pacer. It also refuses `trace` (#91). On a 4-core A53 acting as a hub, `2` raised UDP delivery from about 390 to 490 Mb/s and TCP at 20:10 from about 180 to 238 Mb/s. `3` was no faster, and its queue delay is not measured yet, so start with `2`. On 1–2 vCPU VPSes it only adds CPU (+10–25% per packet).

### Segmentation offload to WireGuard: `gso = /64`

The RX side of `gso` (Linux 4.18+, client and server; issue #46) sends the decoded packets to local WireGuard with UDP segmentation offload. A batch to WireGuard is mostly runs of equal-size packets to one address. Each run, up to that many packets (most 64) and 64 KiB, goes to the kernel as one datagram that it splits back into the same packets. So the send path runs once per run, not once per packet. WireGuard receives exactly the packets it would without it, in the same order. Default off. It works with `pipeline`. On a kernel without UDP segmentation, fecfwd logs that at startup and sends plain packets, in both directions; if the kernel later refuses a group, fecfwd logs it once and sends plain packets from then on. The summary line adds ` | gso pkts N sends N grouped N`, plus ` OFF` once it has turned itself off.

It helps only when packets arrive in bursts, which is when a line is saturated. Behind a smooth shaper, batches hold a packet or two and there is nothing to group. On a 4-core A53 spoke receiving an unshaped line (20:0, 1300 B, about 680 Mb/s offered), inline delivery rose from about 330 to 420–500 Mb/s, with no more client CPU; with `pipeline = /2` it reached about 490 Mb/s. On the same router behind a 200 Mbit/s shaper it changed nothing.

### Status file: `status-file`

`status-file = FILE` (issue #30) rewrites `FILE` every 100 ms with one `key=value` line for another program, such as a shaper controller, to poll. Names keep their meaning in later versions, and new ones may be added. The line goes to a temp file in `FILE`'s directory and is renamed over `FILE`, so a reader sees a whole line, either the new one or the previous one. A goroutine writes it from atomics and a short-held lock, so a slow reader or disk doesn't hold up packets. A failed write, the first one included, is logged once and tried again every 100 ms; forwarding goes on, and the summary line shows the failure until a write succeeds. A reader should treat a missing file or an old `time` as unknown. `-check` warns if the directory isn't writable; it creates an empty file there and removes it.

- `start`: the process start, Unix ns. `seq` counts writes from 1, and starts over with a new `start` after a restart. `time` is the wall clock of the write, Unix ns.
- `wire`: the address that `WIRE` stands for: the server on a client, the listening address on a server.
- Counters for what this end sends. They cover the whole process and only grow: a reaped session's packets stay counted, as in the summary line.
  - `data_pkts` and `data_bytes`: every datagram read from local WireGuard, and its bytes. Datagrams that aren't encoded count too: empty ones, ones over the largest packet, and ones that arrive before a client knows its server. An oversized datagram that is truncated counts the bytes read, at most the read buffer. The summary line's `encoded` counts only the packets encoded.
  - `wire_pkts` and `wire_bytes`: FEC packets, data and parity, charged as `pace` charges them: the inner length, plus the largest overhead of `obfs` with it, plus 28 bytes of IPv4/UDP. They are counted when the packet enters the pacer's queue, or goes to the writer without `pace`. The counts are published before any send call that could block, including the writer's flush when its buffer fills mid-batch, and a retried send is not counted twice. Reports are not included.
  - `eps_wire_bytes` (issue #40): of `wire_bytes`, the parity packets a block carries only because of `short-target`. For a short block whose `short-target` bound exceeds the parity it would otherwise get (proportional, with `short-min`), those are the extra packets. They are charged the same way and at the same moment as `wire_bytes`, and the two are updated and read together, so between any two lines 0 ≤ Δ`eps_wire_bytes` ≤ Δ`wire_bytes`. It is 0 with `short-target = off`, without adaptive FEC, for full blocks, and when the bound adds nothing. Server and client count the same way.
  - `parity_pkts`: parity packets.
  - `m_sum`: each block's parity count summed over its data packets, so `m_sum / data_pkts` is the mean m per data packet.
  - `escapes` and `excess_bytes`: the pacer's, as in the summary line.
- Gauges:
  - `sessions`: live encode loops; one on a client.
  - `pace_queue_bytes`: bytes queued in all the pacers.
  - `pace_queue_age_ns`: the age of the oldest queued packet, 0 when every queue is empty. Each loop publishes what stays queued after every release, before it hands the released packets to the socket. The age is measured to the write, so a blocked send or a stalled loop shows a growing age.
- Parity target (issue #42), in parity shards per full block of `par_k` data packets:
  - `par_target`: with adaptive FEC (`K:MIN:MAX`), the highest current target across live encode loops, each taken at the line's time as the encoder would at that moment (the configured max while a session's reports are missing or stopped). With no encode loop it is the configured max, so startup and a new session read conservatively. With fixed FEC (`K:M`) it is m, including 0. A block already open may use a different value: it is a snapshot, not a record of each block.
  - `par_k` and `par_max`: the profile, `k` and the configured max (adaptive) or m (fixed, including 0).
- The peer's parity target (issue #62), when the peer sends it (every build from issue #93 on; v0.4.x with `-report-target`):
  - `peer_par_target`, `peer_par_k`, `peer_par_max`: the peer's `par_target`, `par_k` and `par_max` as its last accepted report carried them.
  - `peer_gen` (16 hex digits; treat it as an opaque string) and `peer_seq`: that report's generation and sequence.
  - `peer_report_age_ns`: from receiving that report to this line's `time`. It grows while no reports arrive.
  - The six fields come from one report and appear together. They are absent until a target report is accepted (an older peer that doesn't send them), after a TUN peer restart until its first report, and while an unfamiliar generation is pending (below). A client has one peer; on a server they hold the latest accepted report of any session.
  - Once shown, the fields stay until something above replaces or hides them. A peer that goes back to 7-byte reports (a restart into an older build in UDP mode) leaves the last accepted values in place, with `peer_report_age_ns` growing: a 7-byte report carries no generation and may be delayed, so it can't clear them. The age is the freshness signal: a controller treats values older than its own limit (a few report intervals, e.g. 1 s) as unknown.

#### Loss reports

While packets arrive, each end sends a loss report back about every 100 ms. No setting is needed (issue #93):
- `tReportT`, 22 bytes: the cumulative counters `expected`, `lost` (net of late) and `unrecovered`, plus this process's `par_target`, `par_k` and `par_max`, a generation (random per process; in TUN mode the transport instance) and a sequence number. The peer publishes the target in its status file as `peer_*`, so a balancer there can estimate this end's class cap. The signal is approximate: an idle leg sends none.
- `tReportC`, 42 bytes, just before it, once this end knows the peer's k: the loss in full and in short blocks (below).

**What this end knows of its peer.** The peer's `par_k` and `par_max` tell this end how to sort blocks into full and short ones, and which loss runs no parity of the peer's can repair. It takes both from the peer's accepted `tReportT`, for each session on its own. They are unknown until the first one, after the peer restarted, and once the last accepted one is more than 10 s old, as when traffic goes one way only. While they are unknown, no `tReportC` is sent and the reports leave no loss out. The summary line shows them: `peers known 1 k 20 max 10`; on a server, `known` counts the sessions, and values that differ show as `mixed`.

**The peer's version.** v0.4.0 is the oldest supported peer: older ones don't read `tReportT`, so they get no loss counters and stay at max. v0.4.0 and v0.4.1 send the 7-byte report unless they run with `-report-target`; without it this end never learns their k and max, and reports all loss. v0.4.0 doesn't know `tReportC` and drops it: in TUN mode, and without `obfs`, it counts each as `bad`.

Acceptance at the receiver:
- The counters apply as a 7-byte report's. The target is accepted only with `k ≥ 2`, `t ≤ max`, `k + max ≤ 255`, and a sequence above the last accepted one of its generation; a delayed or reordered report is ignored.
- TUN: only the transport's current remote instance counts. A peer restart (new instance) clears the target until the new instance's first report.
- Other modes: a report of an unfamiliar generation hides the target and becomes the candidate. A second report of it with a higher sequence within 1 s confirms it; the previous generation is retired, and the last 8 retired generations are rejected outright. A candidate that isn't confirmed within 1 s is dropped, not retired, and the previous target shows again with its next report.
- The summary line counts `peer-target accepted`, `pending` (a candidate's first report) and `rejected`.

Between two lines with the same `start`, `Δwire_bytes / Δdata_bytes` is fecfwd's own expansion over WireGuard's datagrams. #30's controller divides wire bytes by the HTB class's bytes instead, so its E also includes WireGuard's overhead. `Δ(wire_bytes − eps_wire_bytes)` gives E without the parity of `short-target`.

### Adaptive FEC: `fec = K:MIN:MAX`

`fec = 20:5:10` lets this end pick m per block between 5 and 10 from the loss the other end measures; `20:10` is the same as `20:10:10` (fixed). Design and reasoning: [issue #1](https://github.com/sharneng/fecfwd/issues/1).

- Every receiver (any version from this one on, adaptive or not) sends loss reports back (see above) about every 100 ms while packets arrive, with its cumulative `expected`, `lost` (net of late) and `unrecovered` counters.
- The summary line's `loss-runs` (issue #22) shows how many consecutive packets the wire loses at a time, for finished runs: `longest N unsure N`, then `length:runs/packets` per length class, e.g. `1:120/120 64-127:3/260`. In the traces measured so far, line loss came in runs of at most 27 and an overflowing receive buffer lost longer ones; a long run alone doesn't prove an overflow. Lengths are estimates: a block never seen is sized like the block before it. That is too large if the sender went to smaller blocks inside the gap, which nothing shows. It is too small if the run cut the block before it short and the receiver has no parity for that block (all of it lost, or it arrived after the block's repair was given up). `unsure` counts only the extra packets that an older block's parity suggests for that second case, so `unsure 0` doesn't mean the lengths are exact. It is a diagnostic only and doesn't affect the parity.
- Long loss runs are left out of the loss this end reports, so they don't raise the peer's parity (issues #22 and #93). A run of more than 2 × max lost packets, with the peer's `max` as its reports give it, always breaks a block, whatever parity the peer picks. Each run is judged by the max known when it began, also if that changes before it ends; a run that began while it was unknown is reported. If an overflowing receive buffer or queue caused it, the extra parity adds to the overload. The report leaves out the run's packets and the data unrecovered because of it. The loss around it still counts, and so does the unrecovered data of other losses in a block it cut, if they alone would have broken that block. The full, short and unknown block counts leave out every block that such a run cuts, whole, so neither correction of a peer with a target on average reacts to it; the summary line counts them as `left-out-blocks`. How long a run was is an estimate, kept low: one of a few hundred packets that begins or ends in a small block may still count. It is not a remedy for the overflow itself, and shorter runs still raise parity.
  - A run is judged when the next packet arrives, and no report has it before that. The size of blocks never seen is a guess, so each counts as the smaller of the blocks around the gap, and a block without parity only as large as it showed. A long run can therefore be missed. A sender that goes to smaller blocks and back within one gap can still make a shorter run look long.
  - The local counters stay complete: `wire expected … lost … late … unrecovered` and `loss-runs` include these runs, and `long-runs unreported R packets P unrecovered U` says how much the reports left out. The peer sees only the filtered loss. No wire format or sender change, so the peer can be any version.
  - The peer's targets then cover only the loss outside the long runs, and the loss in them comes on top. This matters most with a target on average, which otherwise raises parity to make up for runs that no parity can repair. It holds without an overflow too, if the line itself loses long runs. In a simulation with 17 % random loss and runs of about 150 to 500 packets, at `target = 2`, data lost rose from 2.0 to 2.8 % and parity fell from 96 to 46 %. With both targets at 0.5 it was 1.9 % at 59 % parity. If the total matters, set lower targets. The A/B harness didn't show that increase at a target of 1 % with one overflow a second (issue #93): loss was the same or lower, with less parity. With random loss alone (10 to 25 %), it changed nothing.
  - Traces have every packet as before. The `report-tx`/`report-rx` records have the counters as sent, without the long runs, and the receiver's trace has the max it went by: `learned_peer_max` in each file's header is the one in force at its start (0: none), and a `peer-max` event marks each change.
- There is one target, `target` (default `0.1!`, in %). With `!`, at most that share of data is lost after repair. Each lost packet is a TCP resend end to end, and TCP slows down on loss: for classic TCP at 200 ms round trip, ~2 Mbit/s per connection at 0.1 %, ~0.7 at 1 %. A stricter target picks more parity, never beyond max (at 5 % loss, k = 20: m 5 at 0.1 %, 6 at 0.01 %). The sender keeps a loss estimate that rises within ~200 packets and falls with a 10 s time constant, and picks the smallest m that meets the target under random loss at that estimate, with no extra margin. If the peer reports more unrecovered loss than the target (bursts), a floor raises m by one at a time; it decays by one per 10 s.
- Without `!` (issue #82), `target` is the loss to end up with on average, not an upper limit. With `!`, m is sized for loss peaks and the burst floor only adds, so clustered loss leaves m well above what the target needs. In four 35 s runs at targets of 1 and 2 %, m averaged 15–25 where the loss model alone asked for 8–12, and 0.7–1.0 % was lost after repair. Without `!`, a correction replaces the burst floor. It adds up the reported data lost after repair above the target, less what stays below it, and moves m up or down, within [min, max], until that loss averages the target. 20 packets' worth of data at the target (2,000 packets at 1 %, 20,000 at 0.1 %) without loss lower m by 0.2; twice the target raises it as much. At max, further loss adds nothing, so m isn't held up after it. When the loss model's m jumps by 3 or more above its last few seconds' average, a correction below 0 is left out until that average catches up, so m rises as fast as with `!`.
  - The same number leaves more loss than with `!`, so choose it again. fecfwd logs the mode at startup. If even min leaves less loss than the target, or max more, the target isn't reached.
  - The correction is over all data. It holds while no data is reported, and across a restart of the peer. `short-target` and `short-min` work as before, and what they repair counts, so full blocks may get less. With many short blocks that is a lot less: they lose little, and m drops until full blocks make up for it. In quiet traffic m may drop to 0, which sends packets without any parity. With `short-target` and the peer's `tReportC`, that is avoided (next item).
  - **With `tReportC` from the peer** and `short-target` here (both the default), there are two corrections, each by its own result: full blocks are held to `target` (data lost), short blocks to `short-target` (blocks failed). The second one scales the loss that the `short-target` bound is read at, between 1/5 and 5 times, so all short sizes move together. It moves only while short blocks sent lately could get more or less parity from it. A short block still gets at least `short-min` and its share of the full blocks' m, so it may fail less than the goal. When full blocks need no parity (m = 0), short blocks still get theirs if `short-target` asks for any; without class reports m = 0 means no parity for either. The summary line shows both corrections of the session that last got a report: `steer full -1.7 short x0.80`.
  - The mode is the sender's own setting, with no wire format change. Loss from an overflowing queue or buffer raises m like any other loss.
  - Reports count shards, not data packets, so the sender turns them into data with the share of data in what it sent over the last 2 s or so.
  - Trace headers record it (as `steer`), each received report's record has the data share used, and `ctl` replays it. `cap` (its controller part) and `target` skip such a leg: under recorded loss, another setting's correction would run to a limit. A trace that starts mid-session doesn't hold the correction it started with, so its replay may never get in step.
- `tReportC` (issue #82) goes out just before each loss report while the peer's k is known: what this end accounted in full blocks (data, and data lost), in short blocks (blocks, and blocks failed), and in blocks of unknown size. It names the k it sorted by; a peer with another k ignores the packet.
  - It is safe with any peer version: one that doesn't know the packet drops it. Only a peer with a target on average and `short-target` uses it. If none arrives for 2 s, that peer goes back to one correction until they return, also while its loss reports go on with nothing new. A short block open at that moment still gets its parity.
  - The receiver learns a block's size from its parity. If none arrives, only the last packet of a full block tells it was full. The rest count as unknown, blocks lost whole included, and the sender divides them by the mix of blocks it sent over the last 2 s or so. If it sent single packets without parity then, they count as those: data for `target`, and a short block each for `short-target`.
  - A packet that arrives after its block was accounted takes its loss back; the block stays in its class. The counters start over with a new random generation when the session or process does, and when the peer's k is another than before. They go on when the same k is known again, and count nothing while it isn't. The sender switches to a new generation at its second report, and drops what it hadn't used of the old one.
  - The summary line shows them: `full-blocks data N unrec N short-blocks n N failed N unknown-blocks n N failed N data N unrec N`. Traces record each one sent (`class-tx`) and received (`class-rx`, with the mix it was divided by), five records each, and `ctl` replays them. A `fectrace` from before this skips them, so its `ctl` doesn't match such a trace.
- m is chosen when a block closes, so it uses the latest report. If the target is 0 when a block opens, the block is one packet with no parity, as with `K:0`.
- A short block (closed by the timeout with fewer than k packets) gets at least `short-min` parity packets (default 2 here), capped by max, when it gets any: m = max(⌈t·k/bk⌉, min(N, max)) for target t. The target is a mean over all traffic and understates the risk to a block of one or two packets, which in the traced daytime loss were most of the failed blocks (issue #16). Full blocks and target 0 are unchanged. The cost: every short block pays N parity packets even at low loss, and at t < N a block of k−1 gets N while a full block gets t. `short-min = 0` is the proportional rule alone. With fixed `K:M` the default is 0; a value given applies there too (m is the cap).
- `short-target = P` (adaptive only, by default the number in `target`; issue #31) adds a lower bound for short blocks that get parity: at least mε(k), the fewest parity packets with which a block of k data packets fails (loses more than m of its k+m) at most P% of the time at the measured loss, capped by max. So m = max(⌈t·k/bk⌉ with the `short-min` floor, mε(k)): it only ever adds. The goal counts failed blocks, unlike `target`, which counts data lost. The bound needs a valid estimate: none until a report after the first (or after a gap of 2 s) carries a loss sample, and none for a block that closes more than 2 s after the last report. The parity target t is read as before. Traces record the bound in force in each block-close record (`fectrace dump` shows it as `bound`). Under random loss the bound binds well past the smallest blocks: at 16.7% loss and P = 0.1, it is 3, 4, 5, 6 for k = 1–4 and 12 for k = 18, where the full-block target is 12.
- Sends max until the first report arrives, then starts halfway between min and max (rounded up: m 5 for `20:0:10`, 8 for `20:5:10`) and adapts from there: up within a few reports, down with the 10 s time constant. Goes back to max if no report arrives for 2 s (older peer, or reports lost). So max is never exceeded and is the fail-safe: set it to the fixed value you would use otherwise. More parity can't fix congestion loss; the cap keeps adaptation from adding more load than the fixed setting would.
- With `min < max` the summary line adds, since the previous line and per data packet sent: `fec m` (average m), `at-min` and `at-max` (% of packets). Often at max: raise max, or the path is congested. Rarely near min: raise min.
- Simulated (60 s at 5,000 packets/s after a 60 s warm-up; `TestAdaptClosedLoop`), `20:0:10` against fixed `20:10`: clean path m 0; 1 % random loss m 2.3, residual 0.011 %; 5 % m 5.6, residual 0.016 %; 15 % m 10 (the max), residual 0.11 % as fixed; ~2 % loss in 2-packet bursts m 6.5, residual 0.05 % (fixed 0.006 %).

## How it works

- Data packets go out at once. Parity follows when a block has k packets, or when the timeout closes a short block (which then gets proportionally fewer parity packets, but at least `short-min`). Nothing waits for FEC unless a packet is lost.
- The decoder delivers each data packet on arrival. Once a block has k of its packets, it rebuilds any missing data packets and delivers them.
- Reed-Solomon comes from [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon), with NEON on ARM64 and AVX2/GFNI on x86.
- Socket I/O is batched (recvmmsg/sendmmsg via `golang.org/x/net/ipv4`). Payloads are never copied in user space: the received buffer becomes the wire packet and the Reed-Solomon shard (see the format comment in [fec.go](fec.go)).
- Each direction runs in its own goroutine. On the server, each client has its own encode goroutine and its own socket to WireGuard, so WireGuard sees one endpoint per client.
- The client's socket to the server is unconnected, so a new WAN address (e.g. a PPPoE re-dial) is used on the next packet.

## Measured on a GL-MT5000 (4 × Cortex-A53, 2.0 GHz), loopback, 1300-byte packets

Same loopback harness and roles for both programs: iperf3 → client (`-f 20:1`, decodes) → server (`-f 20:10`, encodes) → iperf3, in the server-to-client direction. CPU is % of one core per process, read from `/proc`; fecfwd's can exceed 100 % because the Go runtime uses several threads. Measured 2026-12-05 with UDPspeeder 20230206.

| Data rate | UDPspeeder: server / client % | fecfwd: server / client % | fecfwd with 15 % loss: client %, residual loss |
|---|---|---|---|
| 50 Mbit/s | 53 / 30 | 27 / 19 | 24, 0.07 % |
| 100 Mbit/s | (capped at 87) | 44 / 31 | 40, 0.18 % |
| 200 Mbit/s | — | 80 / 55 | 70, 0.49 % |
| Ceiling | **87 Mbit/s** | **~250 Mbit/s** (~236 with `obfs`) | |

## Memory

The decoder keeps a packet's buffer only while its block is incomplete: a finished block gives its buffers back at once and keeps just a 256-bit mask of the indices it has seen, so late packets still count as duplicates. The decoder tracks the last 4,096 blocks (~320 KB per decoder: one per client, one per server session); a packet more than 2,048 blocks behind the newest is dropped as `stale`. With `K:0` a block is one packet, so that is the reordering tolerance: ~200 ms at 100 Mbit/s. Up to v0.1.1 it was 512 blocks, only 256 packets with `k:0`. A block still incomplete 64 blocks later gives up its buffers too; its late data packets are still delivered. Reed-Solomon's inversion cache is off: it keeps one matrix per loss pattern ever seen and never evicts, which grew without bound under real loss (64 MB in 4 minutes at 20 % loss). Without it, rebuilding costs about 20 % more per lost packet in a microbenchmark, but under load the decoder's CPU still went down (less GC work).

Receive-side codec caches are bounded to 64 entries and a weight of 2 MiB per decoder, with a shared 32 MiB weight limit on a UDP server. Weight estimates matrix storage, codec overhead and SIMD scratch space from the shard dimensions. Codec construction also has a replenishing work budget, charged only on cache misses, using a dimension-scaled matrix-construction cost with a minimum of 65,536 work units per codec. Each decoder has a rate of 8,388,608 work units per second and a burst of 67,108,864; a UDP server also shares a rate of 33,554,432 units per second and a burst of 268,435,456 across its sessions. The receiver accepts supported on-wire shard dimensions regardless of its own `fec` (up to 255 data and parity shards combined). If construction is limited, received data is still forwarded and cached profiles can still repair. The summary line reports `codec-limited` repairs skipped by the cache or construction budget.

Decoder RSS, same loopback roles as below, measured 2026-12-06:

| Where | Load | Before | After |
|---|---|---|---|
| GL-MT5000 | 100–200 Mbit/s, no loss or 15 % loss, 15 s | 48–83 MB | 10–11 MB |
| GL-MT5000 | 100 Mbit/s, 20 % loss, 120 s | 134 MB | 11 MB (0.9 MB live heap) |
| linux/arm64 container, Apple M-series | 100 Mbit/s, 20 % loss, 240 s | 205 MB and rising | 12 MB, flat |

On the MT5000, CPU, the ~250 Mbit/s ceiling and residual loss were unchanged (within run-to-run noise).

Without assembly (MIPS, or `-tags noasm`), reedsolomon builds a global 32 MB two-byte multiplication table the first time a codec with fewer than 20 shards in all is used, and a short block (closed by the timeout) has fewer. fecfwd turns that table off on every codec it makes (`noTable16`, which sets the library's private `skip2B` flag; `TestNoTable16` fails if a newer reedsolomon drops it). Short blocks then cost about twice as much maths there, which only matters at low rates, where CPU is plentiful. Pure-Go build, 10 Mbit/s with 10 % loss: RSS 46–51 MB → 12 MB, live heap 32.6 → 0.7 MB.

## Obfuscation: `obfs`

Not encryption (the payload is already WireGuard ciphertext); it hides the fixed bytes and sizes. Each wire packet gets a random 2-byte salt; the first 24 bytes (fecfwd's header and WireGuard's own 16-byte header) are XORed with SHA-256(key | salt), precomputed for all 65,536 salts at start-up (under a second on an A53); 0–15 random bytes of padding follow, with their count masked in the last byte. A packet that doesn't unmask to a valid type is dropped before any session is created. Both ends need the same key; with `obfs = off`, the default with `udp:`, the wire format is plain. Words such as `on`, `true` or `derived` are errors, because as keys anyone could guess them. Cost on the MT5000: 5–10 % more CPU, ceiling ~236 instead of ~250 Mbit/s.

With the TX side of `gso` (issue #52), the padding length is chosen per run instead of per packet: consecutive packets of one inner size to one address keep one length, so the run has one wire size and UDP segmentation offload can group it. A new length is drawn when the size or the address changes, or after a run as long as one group can be (the `gso` limit, at most 64 KiB). The salt, and so every masked byte, still changes per packet; sizes still vary, but from run to run rather than from packet to packet. Without it, the padding stays per packet. If the kernel refuses a group and `gso` turns off, the padding goes back to per packet. The wire format is the same either way (the receiver reads the length from each packet), so only the sender needs this build. `pace` and the status file keep charging each packet the worst-case overhead (18 bytes), not its actual padding. `trace` records each packet's actual padding, so a trace's wire lengths and wire-byte totals are the real ones. `fectrace pace` simulates the pacer with the same worst-case charge. For TUN mode, see Obfuscation in TUN mode.

## Packet traces: `trace = LEG:DIR`

For measuring a path's loss and replaying it against other FEC settings (issue #14). Each end writes one record per packet sent and received, plus block closes, `m` changes, loss reports and events, as 16-byte records (no payload): 32 B per packet (16 at each end), so ~0.5 GB/day per direction at a steady 2 Mbit/s of 1300-byte packets. Files are `DIR/trace-LEG-PEER-DIRECTION-tx|rx-UTC.bin`, one per stream per hour; compress closed ones (`zstd` shrinks them 2–3×) and copy them off whenever convenient.

- LEG labels the leg on both ends' files so they can be paired; give both ends the same name. It can't contain a `:`.
- Recording never blocks forwarding: records go into a process-wide buffer (`trace-buf`, default 2 MiB) written out by one goroutine every 2 s. If the buffer is full, records are dropped and a `gap` event says how many and for how long. Below `trace-min-free` (default 1 GiB) free in DIR, tracing suspends and later resumes (`suspend`/`resume` events). Gap and resume events carry the interval they cover, even across the hourly file change. A file proves recording only up to its `close` or `part-end` record, or up to the next file's start when the writer vouches in that file's header that it wrote every record of the previous one (`prev_records`, the count) and the previous file still holds exactly that many whole records (a truncated copy gets no such credit). A file the writer failed to write (create or write error) is abandoned with neither, so it proves nothing past its last record on disk, and the stream moves on to a new file. `join` never judges a packet outside the proven coverage. SIGTERM and SIGINT flush and close the files.
- A [reload](#live-reload-sighup) that changes `fec`, `target`, `short-target` or (with `-debug pace-obs`) `pace` starts a new **series** of each stream, because `fectrace` replays a stream with one set of settings. `ls` shows it as a stream of its own, with `/r1`, `/r2`, ... after its ID. A packet is in the series that its block was made with, also if it waited in the pacer, and block numbers go on. The receiving end changes series on its own reloads only, so one TX series can pair with several RX series. The replays treat a later series like a trace that starts mid-session. Pacer observations go on once the pacer is idle with full credit.
- Cost: no allocations; one clock read per send call or receive batch, not per packet. Per record, ~9 ns sent / ~12 ns received on an M-series Mac, ~81 / ~135 ns on a GL-MT5000 (Cortex-A53). End to end on the MT5000 at 100 Mbit/s (~14k packets/s each way), tracing adds about 1 point of a core to each end (encoder 44.5 → 45.7 %, decoder 31.7 → 32.5 %). Off (no `trace`): nothing measurable.

`fectrace` (`go install github.com/sharneng/fecfwd/cmd/fectrace@latest`) reads them:

```sh
fectrace ls trace/*.bin                      # the streams found, their spans and gaps
fectrace dump FILE                           # one file as text
fectrace join trace/*.bin                    # pair each direction's TX and RX and classify every packet
fectrace stats -window 10m trace/*.bin       # join, plus a table per window
fectrace join -csv packets.csv trace/*.bin   # one row per packet sent, for simulation
fectrace floor -n 0,2,3 -min 0,2 -eps 0,0.1 trace/*.bin # join, then replay it with parity floors, minimum targets and short-target goals
fectrace ctl trace/*.bin                     # replay the adaptive controller over the recorded reports, checked against the recording
fectrace rise -episode FROM/TO trace/*.bin   # loss episodes: how long until parity reached max, and what a faster rise could recover
fectrace cap -episode FROM/TO trace/*.bin    # more parity: forced counts in the episodes, other maxima all session, wire load
fectrace target -tie-shorteps trace/*.bin    # other loss targets (and short-target): loss outside episodes, wire, by block size, windows, runs
fectrace pacelat trace/*.bin                 # pace-obs streams: each packet's pacer wait split into the pacer's, the loop's and the send call's
```

The recorded reports, class reports included, leave out long loss runs: those over twice the sender's max as the receiver knew it. A trace has that max from the header (`learned_peer_max`) and the `peer-max` events; one from before issue #93 has `peer_max`, if the receiver ran with the old `-peer-max`. Loss, runs and unrecovered data in `join`, `stats` and the replays come from the packets and stay complete. Whatever replays the reports (`ctl`, `rise`, `cap`, `target`, `floor -eps`) sees what the sender's controller saw, which is right for checking it; `join`, `stats` and the controller check print a line saying so. In `rise`, an episode of long runs can therefore have an onset but no eligible sample. `cap` and `target` note any replayed max other than the receiver's: it would have left out other runs, so those rows are approximate. If the max changed during the capture (it became known, expired, or the sender restarted with another), or a change wasn't recorded, no setting is replayed with one limit throughout, and every row but the control is marked approximate.

Trace files are input, not trusted. A header's stream must be `tx` or `rx`, its direction `up` or `down`, and its `fixed_wire_overhead` 0 (UDP) or 40 (authenticated TUN); the parts of one stream must agree on that overhead and on obfuscation; and a sent packet's wire length can't pass the 65,507-byte UDP maximum. A file that breaks these is refused, naming the field. Analysis memory follows the packets, not the time they span: `stats` lists only windows with packets in them, and the loss bins `rise` uses are sparse. `cap` and `target` still bin wire load densely per 10 ms (and `target` windows unrecovered data per 100 ms), so they plan every such array they hold at once, percentile scratch included, and refuse with an error a set whose arrays would take more than 1 GiB (a day or more, depending on the legs); timestamps anywhere in the 64-bit range are handled exactly or refused, never wrapped. `-csv` quotes fields as CSV requires, so a leg label with a comma, quote or line break stays one field, and puts an apostrophe before a label that starts with `=`, `+`, `-` or `@` (or their full-width forms), white space, or a control or invisible format character, so a spreadsheet shows it as text even after its import trims or normalizes the label; ordinary labels and all numbers are written as before.

`join` pairs a TX stream with the RX stream of the same leg and direction automatically, and only when exactly one candidate has ≥ 99 % of its received IDs among the packets sent; otherwise it reports the ambiguity, and `-pair TX=RX` (set IDs from `ls`, or unique substrings) names the pair, still verified. Each packet sent is `delivered`, `late` (after the decoder gave up on its block), `lost`, `send-failed` (the send call failed: not line loss) or `unknown` (the receiver wasn't recording when it would have arrived, plus `-grace`, default 2 s; e.g. a killed or truncated trace). Line loss is lost / (delivered + late + lost); the FEC figure counts data packets whose block got fewer than k packets, over blocks whose every packet has a TX record (k and m from the block's close record) and none unknown. Clocks needn't agree: the delay floor and drift are fitted from the data, and delay variation is relative to them.

`floor` replays each joined direction as if the sender had used `short-min = N`: every judged block shorter than k that has parity gets `max(m, min(N, mmax))` parity packets (k and mmax from the header's `fec`), and the blocks are judged again. `-min L` also replays an adaptive minimum target of L (as `k:L:max`). At target 0 the encoder sends each data packet as a block of its own; at a positive target it collects them into blocks of up to k, closed by `-timeout` (give the sender's `block-timeout`; default 4 ms). So runs of zero-target blocks are first re-formed that way from their send times; then each block gets at least `⌈L·k/bk⌉` parity, and the floor applies to every short block. Block counts are of the replayed blocks. The controller's own reaction to a setting isn't replayed. Recorded packets keep their recorded outcomes. The added packets were never sent, so their outcome is **modeled**, three ways: `both-lost` (lost only if the block's last packet and the next packet sent were both lost), `either-lost` (lost if either was), and `chain` (a two-state chain continuing from the block's last packet, P(lost after lost) and P(lost after delivered) measured per minute over recorded packets sent within 1 ms of each other; expected values). Each state's estimate needs 100 transitions out of it in its minute, else the session's are used; where the session has too few too, the added packets count as lost, and the `fallback` column counts those blocks. Per floor and model it reports the parity bytes added as a share of data bytes, unrecovered data packets, failed blocks, and blocks saved, per session and totalled per leg. N = 0 must reproduce `join`'s figures, and does. It can't see loss that the extra parity would itself cause.

`-eps P` (in %) also replays `short-target = P` with each setting: the sender's own loss estimator runs over the reports it recorded (`report-rx`), and each short block that closed with a valid, fresh estimate gets at least mε(k) at that estimate. Those reports come from the recorded run, so the replay can't show how the extra parity would have changed later reports or the sender's queueing. With any `-eps` above 0 the per-leg totals add a table by block size (chain model): blocks, raised, failed blocks, unrecovered data and added bytes as replayed; then, for the blocks that closed with a live estimate only, their replayed failed blocks and unrecovered data next to what the loss model expects for them at that estimate. Under `-min`, a re-formed block's estimate is read where the encoder would close it: at its k-th packet, else at the timeout. Totals sum each setting and model over the sessions that replayed it, and say so when that isn't every session.

`ctl`, `rise` and `cap` (issue #33) replay the adaptive controller itself: its loss estimator, `pick`, burst floor, report-gap rule and `short-target` table run over the reports the sender recorded (`report-rx`), and each block gets the m the controller would have given it at its open and close. `-minpar` (default 2) gives the sender's `short-min`, which the trace header doesn't record. A trace that starts mid-session is seeded at the m of its first adapt record, and counted from its sync point: the first report at least `-warm` (2 m) in after which the replay's m matched the recorded m for `-quiet` (10 m). From there `ctl` checks every report's m, every recorded m change, and every block close's m and bound against the recording. `rise` and `cap` run only on a leg whose replay matches at least 99.5 % of reports, of recorded m changes, of block closes' m, and of the block closes where a `short-target` bound applies (either side above 0); a run with no recorded changes or no bounds passes those parts. Each `-episode FROM/TO` (RFC 3339; TO may be a time of day on FROM's date) marks a loss episode.

`rise` finds, per episode, the loss onset (the first 1 s from `-onset-lead` 30 s before the episode at least `-onset-rise` 10 points and `-onset-ratio` 1.5× above the minute before, over at least `-onset-pkts` packets), the first eligible loss sample after it (at least `-min-shards` 100 expected shards, above the estimate), and the first full block closed at max after that, labelled when the controller was already at max or never got there. It splits the episode's recorded unrecovered data at those times, and gives the best case for any faster rise: every block with parity from the eligible sample to the episode's end at max.

`cap` forces parity counts (`-forced`, default 20,25,30,40) on the full blocks in the episodes' minutes, by local loss (±0.5 s, 5 % bands): failed blocks with the random-loss expectation beside them, and unrecovered data and added bytes; then replays the controller with other maxima (`-caps`, same default; with `-rise P` also a faster rise, a sample of at least `-min-shards` shards P points above the estimate setting it) over every block from the sync point, in the episodes and outside. A block given fewer parity than it had keeps its first ones (any of the 255 shard positions). A block whose zero-target decision would change under any candidate is excluded for all of them and the control (it would have been grouped differently), keeps its recorded traffic, and is counted: every candidate is compared with the control on the same blocks. Each leg skips a candidate below its adaptive minimum or with more than 255 shards. The candidates' added wire bytes are put at each block's close, against the recorded wire load per 10 ms, 100 ms and 1 s (max and p99.9), per leg and for both legs together (the other as recorded), with failed blocks, unrecovered data and added bytes in the episodes and outside; each is gated against the replayed recorded maximum (the control): unrecovered data down at least 25 % and 0.05 points, added wire bytes at most 10 % of the leg's, 1 s p99.9 at most 450 Mbit/s, no 100 ms window above 500 Mbit/s that wasn't above it as recorded, and both legs' seconds above 300 Mbit/s at most 1.5× the recorded. Added shards' outcomes are modeled three ways: `chain-60s` (as `floor`'s chain), `chain-episode` (inside an episode, the chain fitted over the episode's packets) and `pessimistic` (each state's highest of the window's, the pair's and the episode's fits); the gates use `pessimistic`, and a gain under `chain-episode` only is reported as inconclusive. All three are fixed-feedback estimates: the recorded reports drive the controller, so better repair can't change later reports' unrecovered counts, or the burst floor.

`target` (issue #36) replays the controller with other loss targets (`-targets`, %, default 0.1,0.3,0.5,1,2) and optionally other maxima (`-maxes`; default the recorded max). Every other setting is as the leg's trace header recorded it (`fec`, `short-target`; `short-min` from the flag `-minpar`), unless `-tie-shorteps` sets each setting's `short-target` to its target. The target replaces the recorded one in both places the controller uses it: turning the loss estimate into m, and the burst floor's threshold. The estimate doesn't depend on the setting. So a mid-session trace seeds every candidate with the estimate the recorded controller is seeded with (from the recorded target and max), and each candidate picks its own m from it. The recorded setting is always replayed as the control.

As in `cap`, the controller must reproduce the recording first. Blocks are compared only where every candidate replayed them without regrouping, and the control's unrecovered data on them must equal the trace's. A block that gets fewer parity shards than recorded keeps its first ones, an exact outcome. Its removed shards come off the wire load where they were sent, except send failures. A block that gets more takes the added shards' outcomes from the loss mappings, and their bytes go at the block's close. The wire span runs to the last send of a compared block.

The main table gives, per setting (windows here and below are aligned to wall-clock 100 ms and seconds, so they are the same in every run):
- unrecovered data outside the episode minutes (each `-episode` widened to whole minutes), and its share;
- wire bytes against the control;
- 1 s windows with at least 100 unrecovered data, by block close, outside the episode minutes;
- the episode minutes' unrecovered data.

Then the detail per setting:
- parity per data packet;
- the time with the target at max (from report to report: m at max after the report, or no report for 2 s) and the data in blocks whose target was max;
- unrecovered data (all three mappings) and its share;
- wire against the recorded, with the 1 s p99.9 and 100 ms max rates;
- the blocks whose outcome depends on shards never sent, and how many of those fell back to failed for want of a fit;
- per block size (1, 2–4, 5–9, 10–14, 15–19, 20+), unrecovered data and parity per data;
- unrecovered data in 100 ms and 1 s windows (windows with at least 1, 10 and 100, the largest, and the p99.9 of those with any);
- runs of consecutive unrecovered data packets in send order (a block not compared ends a run; a modeled block counts as failed at p ≥ 0.5);
- per `-episode`, the episode's unrecovered data.

All of it is a fixed-feedback estimate: later reports, and so the estimate and the burst floor, are the recorded ones whatever a setting would have changed. A setting that repairs less would see more unrecovered data in later reports; one that repairs more (such as `short-target` on a leg recorded without it), less. The replay can't tell which way the closed-loop result would move.

## A/B harness (`bench/ab.sh`, issue #73)

`bench/ab.sh` runs two whole fecfwd processes against each other over an impaired network and compares two versions, the release gate before a new version goes to a router or hub. It has three Docker containers on an internal network:

- a hub;
- a spoke;
- an attacker for the hostile-load scenario.

Each scenario runs on both versions, alternating A, B, A, B.

```sh
MODE=quick bench/ab.sh v0.3.0 main   # check the harness: 1 run per case, 20 s, no soak (~30 min)
bench/ab.sh v0.3.0 main              # full: 5 runs per case, 60 s each, then a 2 h soak (hours)
```

**Inputs and output**
- A and B are Linux fecfwd binaries, or git refs that the script builds for the Docker host's architecture.
- It needs Docker with `NET_ADMIN`, netem and `/dev/net/tun`, plus Go and openssl on the host.
- Results go to `bench/out/ab-<date>/` (not committed), one directory per scenario, case, version and run. They hold the logs, the traffic result, RSS/CPU samples and `meta` (flags, profile, netem seed), with `report.md` at the top.
- `go run ./bench/abtool report DIR` rebuilds the report.

**Setup**
- **Options:** the production settings sit in one place at the top of the script, in both forms: for the options up to v0.4.1 (`HUB_FLAGS`, `SPOKE_FLAGS`, `COMMON_FLAGS`) and for the new ones (`HUB_NEW`, `SPOKE_NEW`, `COMMON_NEW`). The script finds out from each binary's `-h` which form it takes, and stops if it can't tell. It then compares the settings in effect on both sides, and stops if they differ. To change one side's variable, set its counterpart too, unless both binaries take the same form. The report lists each side's form, options and settings.
  - Hub: `-s`, `fec = 20:0:10`, `short-min = 2`, `target = 1!`, `short-target = 1`, `gso = 64/`.
  - Spoke: `fec = 20:0`, `pipeline = /2`.
  - Both legs use `obfs`: in UDP mode a fixed key, in TUN mode the derived one. `OBFS=0` turns it off (not for `hostile`).
  - TUN legs also use `cipher = gcm`, a device MTU of `TUN_MTU` (1384) and, on the hub, `tun-allow`.
- **Network:** netem on the hub's egress (the downlink, which carries the parity) applies the loss profile. Both directions have a fixed 75 ms delay and no jitter. No `-debug drop`. Each run seeds netem with `NETEM_SEED`+run, so A and B face the same random loss sequence in a run.
- **Loss profiles:** fitted to production traces (issue #73), each overridable through its environment variable:

| Profile | Variable | Shape |
|---|---|---|
| `clean` | `NETEM_CLEAN` | 0.1 % reordering, no loss |
| `night-bad` | `NETEM_NIGHT_BAD` | Gilbert–Elliott, ~13 % loss, 0.3 % reordering |
| `day` | `NETEM_DAY` | Gilbert–Elliott, ~15.7 %, mostly single losses |
| `overflow` | `TBF_OVERFLOW` | a shallow bottleneck (`tbf rate 150mbit burst 32kb latency 5ms`) fed by bursts of `OVERFLOW_BURST` packets |

  `overflow`'s loss depends on the sending rate, so adaptive parity can make it worse.

**Traffic**
- **TCP:** iperf3 `-R` with `STREAMS` streams over the TUN leg.
- **UDP:** `abtool flow-server`/`flow-client` at `RATE` Mbit/s, over either leg.
  - The flow server sends to whichever address its client's latest hello came from, as WireGuard does. So the stream follows a spoke that comes back from a new address, which iperf3 `-u -R` can't do.
  - It counts loss, reordering, the longest gap and holes of 64+ packets.
  - Its throughput covers the whole run, and the gaps before the first packet and after the last are reported separately. A timeline of 250 ms buckets shows when delivery came back after a restart or redial. Only the end of the window ends it normally: any other read error is recorded and the client exits 1.
- Case names give the leg and the traffic: `tun-tcp`, `tun-udp`, `udp-udp`.

**Scenarios**
- `steady`: each loss profile and each case.
- `restart`: the hub, or the spoke, is stopped and started again halfway through.
- `redial`: halfway through, the spoke restarts from a new source address and port while the hub still holds its old session (UDP mode) or must move the endpoint (TUN).
- `hostile`: the attacker sends 2,000 packets/s at the hub's port during the transfer, an equal mix of three kinds:
  - garbage;
  - well-formed frames (with the key), each from a new source address and port, which ask for a session (TUN: handshake initiations);
  - frames that pass the first check but are inconsistent: parity whose k, m and index change within one block, data far ahead in sequence (TUN: data frames with unknown sessions and wrong tags).
- `churn`: the profile cycles clean → night-bad → clean → day, changing every `CHURN_S` seconds (5 s) for the run's `DUR`, so the adaptive m keeps moving. `tc qdisc change` keeps the queue, so a switch itself drops nothing.
- `mixed`: hub A with spoke B and the reverse, and, if A takes the old options, both again with `OLD_OPTS` on its side (`-opt`; default `-report-target`, for v0.4.1 also `-report-classes 20 -peer-max 10`). A must be v0.4.0 or later.
- `soak`: 2 h (`SOAK_DUR`) of `SOAK_CASE` under `night-bad`, sampling RSS every minute.
- `SCENARIOS`, `PROFILES`, `STEADY_CASES`, `RUNS` and `DUR` select a subset.
- `OUT` must be new or empty: the script refuses one with files in it, so old runs can't be reported under a new plan.
- Before the first run, the script writes `OUT/plan`: an ID, the mode, any of those settings (and `SOAK*`) set in the environment, one line per planned run with its duration, and a closing `end N`. Every run's `meta` carries the plan's ID. The soak is planned once per label.

**Reading the report**
- There is one table per scenario.
- Each figure is the median over the runs, with [min–max] when there is more than one run.
- The report is checked against the plan. Every planned scenario, case and label gets a row and a check, including those with no runs, so a stopped or partial matrix shows as INCOMPLETE. A subset run says so at the top, with the settings that narrowed it. A run counts only if its number, duration, mode and plan ID match its planned entry. A missing, empty or unfinished plan makes every check INCOMPLETE.
- A summary line counts the checks that pass, FAIL and are INCOMPLETE. In `MODE=quick`, the report is marked as a smoke check, not the release gate.
- Columns:
  - throughput, plus the UDP flow's own loss and longest gap;
  - resume: for restart and redial, the time from the action to the first delivery after it (flow: 250 ms buckets; TCP: iperf3's 1 s intervals);
  - the spoke's `unrecovered` and `rebuilt`, in percent of the data packets it should have delivered (`delivered + rebuilt + unrecovered`). Parity isn't in that denominator, so sending more parity can't lower the figure. `lost` is in percent of the wire packets (data and parity), as a diagnostic;
  - hub/spoke `codec-limited` and `rx-limited` (main only, `–` on v0.3.0);
  - the hub's `session-limited` and `session-rate-limited`;
  - `bad` and `reports` (reports received), hub/spoke;
  - peak RSS and CPU (% of one core).
- `check` is pass, **FAIL** (a criterion not met) or **INCOMPLETE** (evidence missing). Evidence means every planned run of both versions, each with valid metadata (`seconds`, `runs_expected`), a valid traffic result and exit status 0, and traffic that lasted the run's window (within 2 % or 1 s), plus the counters the check reads, B's limit counters included (the session counters only in UDP mode). For the soak, it also means samples on both ends covering the run.
- For an A/B case, `check` applies the pass criteria to B:
  - B's throughput is within 5 % of A's;
  - B's unrecovered rate is no worse than A's beyond the larger run-to-run spread;
  - every limit counter is 0 in every run (under hostile load, the hub's may count the attacker; the spoke's must stay 0). This holds in `mixed` too, for the B end, and in B's soak;
  - restart and redial: in every run, delivery resumes after the action and lasts to the end (flow: a trailing gap under 2 s; TCP: bytes in the run's last quarter);
  - under hostile load, B's throughput is within 5 % of its own `steady` figure under the same profile;
  - for the soak, RSS doesn't grow from the second quarter of the run to the last.
- With one run (`MODE=quick`) there is no spread. TCP under 13 % loss also varies widely from run to run, so a quick report's `check` column is a smoke signal, not a verdict.
- **`mixed`:** each label has its own check:
  - the transfer runs, and each side takes the other's reports;
  - neither counts packets as `bad`, but for the class reports B sends to an A that told it its k (`-opt`) and doesn't know them (v0.4.0, over TUN or with `OBFS=0`).

**Long loss runs (`reports-PROFILE`, issue #93).** Not in the default matrix. B, a build from between v0.4.1 and the new options (only those have `-peer-max 0`), runs at both ends, once with the reports as they are (`leave`) and once with `-peer-max 0` (`all`: they leave nothing out), with the same seed in a pair and the order alternating. Traffic is a UDP flow each way, both through PROFILE (`tun-bidi`), and one downlink flow (`tun-udp`). Besides the profiles above there are `spikes`, `day-spikes` and `night-spikes`: a clean line, day or night-bad through the overflow profile's bottleneck, with 200 packets back to back once a second (`SPIKE`), which lose one long run each time. `abtool reports OUT` then compares the pairs per direction: the max learned, the runs left out, loss after repair and parity, all from complete counters. Runs side by side need different `NET`s:

```sh
NET=10.71.7 SCENARIOS=reports-spikes RUNS=8 DUR=40 SOAK=0 OUT=out bench/ab.sh fecfwd fecfwd
go run ./bench/abtool reports out
```

## Known limits

- IPv4 only.
- MIPS (e.g. a Ubiquiti ER-X, kernel 4.14): build with Go 1.27.2 or later (`go.mod` pins `toolchain go1.27.2`, so `go build` fetches it). Go 1.26.0 binaries crash there at start-up (`futexwakeup ... returned -89`). Without assembly the Reed-Solomon maths is plain Go. ER-X loopback (MIPS 1004Kc, 880 MHz, 1300-byte packets, % of one core): at 10 Mbit/s the 20:10 encoder takes 64 % and the decoder 38 % (44 % with 10 % loss, 0.17 % left unrecovered); UDPspeeder takes 60 % and 45 %. 20 Mbit/s passes without loss (UDPspeeder loses ~23 % there); both saturate around 30 Mbit/s. RSS 4–7 MB per process. Leave memory headroom on 256 MB routers: an ER-X with ~110 MB free ran out of memory (the OOM killer took tailscaled first) when two fecfwd test processes from before the fixes above ran beside its live services.
- Adaptive FEC can't tell congestion loss from random loss: on a path whose loss grows with the parity sent, it goes to max (simulated: same as fixed). Max is the guard.
- `peer_*` in the status file is per process, not per session. It is meant for a client, which has one peer; a server publishes it only as a by-product, for the intended setup of one server process per client on its own port. With two client processes on one server process, the server's `peer_*` fields are not meaningful, and nothing should read them. What the server uses itself, a peer's k and max, it keeps per session.
- UDP forwarding has no authentication at the FEC layer; `obfs` only hides their format. A new server session requires a valid FEC frame and available admission capacity. Sessions close after 10 minutes with no valid traffic either way (client data or reports, or WireGuard sending to the client).

## Build

```sh
go install github.com/sharneng/fecfwd@latest   # or, from a checkout:
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fecfwd-arm64 .
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fecfwd-mipsle .
go test ./...
go test -tags noasm ./...   # the pure-Go maths, as on MIPS
```

## Fuzzing

Go fuzz targets cover the parsers that take bytes from anyone who can reach fecfwd's ports. Each checks the limits its code promises, not only that nothing panics:

- `FuzzDecoder`: frame sequences (real encoded blocks with losses, raw frames, fuzzed header fields) into the FEC decoder, with small buffer and codec budgets. The buffer count matches what is held and stays within the per-decoder and shared limits, the codec cache stays within its entry, weight and build budgets, and each block counts in `rx-limited` at most once.
- `FuzzServerAdmit`: first packets from many sources into UDP server session admission, with reaping and closing. A frame the server refuses creates no session and spends no attempt credit, the global and per-address limits hold from admission until a closed session is collected, and opens stay within the attempt rate.
- `FuzzTunOpen`: crafted, mutated, replayed and withheld datagrams to both ends of a TUN pair (every protection mode, with and without `obfs`). A datagram the other end did not produce changes nothing: no session, no endpoint move, no replay window step, no queued initiation. A replayed data frame changes no session, and only a fresh authenticated frame moves the endpoint.
- `FuzzMatchesReference` (`internal/chapoly`): any key, nonce, data and lengths through the 32-bit ChaCha20-Poly1305. Sealing and opening, apart and in place, give `golang.org/x/crypto`'s bytes, and a changed tag is refused without writing any plaintext.
- `FuzzReport`: loss reports of either type, any length and any counters, with target fields from few generations and small sequences, into the parity controller and the peer target (TUN and not). The chosen m, its floor and every short-block bound stay within `fec`'s range. Only a full `tReportT` reaches the peer target. A refused report changes nothing, and an accepted one is valid, of the current or candidate generation (never a retired one), with a sequence above the last. The target shown is hidden while a candidate is pending.
- `FuzzObfsUnwrap`: any bytes and lengths into `obfs` unwrapping. It returns an inner length within the datagram or refuses without touching the buffer. Unwrap passes only fecfwd's own packet types. Wrapping then unwrapping gives back the packet for every length and padding.
- `FuzzConfigFile`: any text as a config file, for a client and a server with UDP and TUN. An error names the line and never shows what was given, `-check` shows no secret, and accepted settings are within the limits that the start relies on.
- `FuzzWireFile`: any text as a `WIRE` file. What is accepted is one IPv4 address or name with a port number.
- `FuzzTraceFile` (`internal/tracejoin`): up to four trace files, with fuzzed or raw headers, records and partial tails, loaded and analysed as `fectrace` does (pairing, join, windows, loss bins, block windows, wire bins). A file is refused or read whole, with a valid header and TX wire lengths within the UDP maximum. Every packet is counted once, rates are probabilities, and a dense array is planned within `MaxBinBytes` or refused.

`go test ./...` runs only their seeds and any saved failures, in milliseconds. Mutation runs are for `bench/fuzz.sh`, before a release:

```sh
bench/fuzz.sh release           # 1h each on the decoder, admission and TUN targets, FUZZTIME (default 10m) on the others
bench/fuzz.sh                   # every target, FUZZTIME each
bench/fuzz.sh FuzzDecoder 1h    # one target
```

A change to one of these parsers can run its own target for a few minutes. When a run fails, Go saves the input under the package's `testdata/fuzz/<Target>/`. Fix the bug in its own PR and commit that file with the fix, so every `go test` reruns it. The fuzz cache grows in `$(go env GOCACHE)/fuzz`; `go clean -fuzzcache` clears it.
