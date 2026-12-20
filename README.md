# fecfwd

A lean forward-error-correction (FEC) forwarder for UDP tunnels such as WireGuard over lossy links, with an optional native Linux IP tunnel. It does the same job as [UDPspeeder](https://github.com/wangyu-/UDPspeeder) in mode 1, with about a third of the CPU per Mbit/s.

**Status: in use.** Since 2026-12-06 it carries a live WireGuard tunnel between a GL-MT5000 (client) and an x86_64 hub (server), with `-kfile`. It isn't wire-compatible with UDPspeeder.

## Use

```sh
# server (e.g. the hub): clients reach UDP FEC_PORT, WireGuard listens on 51820
fecfwd -s -l 0.0.0.0:FEC_PORT -r 127.0.0.1:51820 -f 20:10

# client (e.g. the router on the lossy side): WireGuard's peer endpoint is 127.0.0.1:LOCAL_PORT
fecfwd -c -l 127.0.0.1:LOCAL_PORT -r HUB_IP:FEC_PORT -f 20:1
```

`-f k:m` is what *this end* adds to what it sends: m parity packets for every k data packets (k >= 2). Put the heavy ratio on the end that sends into the lossy direction. Other flags: `-timeout` (close a part-filled block, default 4 ms), `-maxpkt` (largest UDP payload forwarded, default 1500 bytes; fecfwd adds 8 bytes of header, 10 on parity, plus up to 18 with `-k`; give both ends the same value), `-stats 10s` (log counters), `-rcvbuf`, `-drop 0.15` (test only: drop that share of received packets; `-stats` then shows `testdrop`, the count) and `-pprof 127.0.0.1:6060` (debug, only in builds with `-tags pprof`: serves Go's pprof). `-stats` lines count `oversize` datagrams dropped (payloads over `-maxpkt`, and wire packets longer than the largest valid one), and also carry the decoder's counters (`delivered`, `rebuilt`, `dups`, `stale`, `bad`; on a server summed over all sessions, including closed ones, plus the live `sessions` count) and the runtime's memory figures. `rebuilt / (delivered + rebuilt)` is the share of packets FEC repaired. After `|`, `wire` gives the loss of the direction this end receives, accounted per block once it is 64 blocks old: `expected` shards (data + parity), `lost`, `late` (arrived after their block was accounted as lost: subtract them), `unrecovered` (data lost and not rebuilt), and `reports` received from the peer. After the next `|`, failed sends on all sockets (issue #16): `send-errors`, errors a send call returned, with their classes (`nobufs`, `refused`, `unreach`, `perm`, `other`, only those seen); `partial-batches`, `sendmmsg` calls that sent a prefix and returned the short count (Linux discards their cause, so they have no class; the rest is sent again); `send-abandoned`, packets given up on (traced as `send-failed`); and `errqueue`, ICMP errors drained from the FEC socket's error queue. A failed attempt whose retry succeeds is not abandoned. Drops later than the send call (the NIC, the hypervisor, the path) aren't here, and the qdisc's own counters (`tc -s qdisc`, the kernel's UDP `SndbufErrors`) stay the ground truth for fq drops.

### Native Linux IP tunnel (issue #50)

`-tun IFNAME` forwards IPv4 packets directly between a pair of Linux TUN interfaces over FEC. The hub runs one process and uses one UDP listen port and a separate TUN interface per spoke. The spoke initiates the session to the known hub address, including through CGNAT. Change the spoke's local port on restart as needed; the hub learns its authenticated endpoint. Existing UDP-forwarder invocations continue to use their existing wire format.

**Configuration.** Generate one X25519 key pair per endpoint and one independent random 32-byte PSK per link. These files contain raw binary bytes, not PEM or base64. For example, with OpenSSL, on each endpoint:

```sh
umask 077
openssl genpkey -algorithm X25519 -out tun.pem
openssl pkey -in tun.pem -outform DER | tail -c 32 > tun.private
openssl pkey -in tun.pem -pubout -outform DER | tail -c 32 > tun.public
# Generate once per link, copy securely to the other endpoint:
openssl rand 32 > tun.psk
```

Exchange public keys and securely provision the PSK. Keep private keys and PSKs readable only by the service account. The commands below use example tunnel addresses and a 1500-byte IPv4 WAN path MTU. Run as an account with access to the configured TUN device.

```sh
# Hub:
ip tuntap add dev fec-spoke mode tun
ip addr add 10.91.0.1/30 dev fec-spoke
ip link set fec-spoke mtu 1422 up
fecfwd -s -tun fec-spoke -l :41000 -f 20:10 -maxpkt 1422 \
  -tun-private-key hub.private -tun-peer-key spoke.public -tun-auth-keyfile tun.psk \
  -tun-allow-src 10.91.0.2/32 -wire-gso

# Spoke (WAN UDP endpoint can be ephemeral, or set a chosen local port):
ip tuntap add dev fec-hub mode tun
ip addr add 10.91.0.2/30 dev fec-hub
ip link set fec-hub mtu 1422 up
fecfwd -c -tun fec-hub -l :0 -r HUB_IP:41000 -f 20:0 -maxpkt 1422 \
  -tun-private-key spoke.private -tun-peer-key hub.public -tun-auth-keyfile tun.psk \
  -pipeline 2 -wire-gso
```

Use the same protection mode at both ends. The default `-tun-auth-alg gmac` authenticates all data, parity and reports while leaving their contents visible on the path. Set `-tun-auth-alg gcm` on both ends to encrypt and authenticate the complete inner FEC datagram with AES-256-GCM. Both expose packet sizes and timing. `-tun-unsafe` is for isolated benchmarks only and requires fixed `-l` and `-r` endpoints at both ends.

The supported inner packet size is `-tun-path-mtu` (default 1500) minus 28 bytes for IPv4/UDP, 10 for the largest FEC header, and 40 for authenticated framing (1422 bytes). The ordinary TUN interface must be up with MTU at most `-maxpkt`, which defaults to that path budget in TUN mode. Set both ends to the same limit and lower it for a smaller WAN MTU (e.g. PPPoE: set 1492 at both ends, with maximum inner MTU 1414). Clamp TCP MSS to the selected route MTU when needed. IPv6 and malformed/truncated IP packets are dropped; path MTU is configured, with no automatic discovery or fragmentation in fecfwd. TUN uses ordinary packet read/write, with no VNET_HDR/offloads enabled. Choose queue lengths based on loaded latency and drops.

**Routing and hub isolation.** The example creates only a point-to-point link. To carry Internet traffic, configure forwarding and NAT on the hub, SNAT spoke egress to the assigned TUN address and route only Internet destinations into TUN, retaining a direct WAN route to the hub UDP endpoint. The hub requires an explicit `-tun-allow-src` list of IPv4 prefixes for decoded traffic, including recovered packets. Restrict it to the assigned spoke IP. The spoke may optionally restrict sources too. Install the hub firewall before enabling forwarding: block TUN access to hub services, private/local destinations and other peers, and allow only the intended public-WAN egress and established return traffic. Limit incoming UDP access as appropriate. Keep private-LAN connectivity on a separate route/tunnel. Interface addresses, firewall, shaping, health checks, port hopping and failover remain the routing service's responsibility.

**Compatibility and measurement.** Both TUN directions use the normal fixed or adaptive FEC, short blocks and feedback. `-pipeline 2|3` is available on either peer; `-pipeline-tx 2|3` continues to require unpaced operation with ordinary `-trace` off. Pacing and `-pace-obs` work with inline TX, and `-trace` records the fixed 40-byte wire overhead for fectrace. `-wire-gso` groups runs of equal-size wire datagrams (before the kernel segments them), with the existing partial-send accounting and fallback. It can be used in UDP mode too, with or without `-k` (see Obfuscation). `-gso` still means local UDP delivery to WireGuard. TUN rejects `-gso`, `-k` and `-kfile`.

`-stats` includes rejected IP packets, authentication and replay rejection reasons, initiation Noise reads, cheap replay rejections and rate-limited attempts, accepted reordered packets and deepest accepted lag, confirmed sessions and endpoint migrations. `wiretx` and `wirerx` count protected data/parity/report datagrams successfully submitted to the kernel and accepted after authentication, respectively, with IPv4/UDP bytes. Control byte counts are separate (sent successfully and received control-shaped packets); control packet counts include attempts. The existing status wire bytes and pacing charge remain data/parity offered bytes including IP/UDP and protection overhead. An optional `-tun-wire-trace FILE` (new file) records session/counter, FEC type/block/shard, send-call start/return, receive batch time and result in CSV. Join to a capture by session and counter; received rejected counters are unverified. This diagnostic adds logging overhead. Run capacity benchmarks with it off.

#### TUN session and wire protocol v1

Noise IKpsk2 with X25519, AES-GCM and SHA-256 establishes fresh directional transport keys. The prologue binds the version and configured protection mode. The wire header starts with ASCII `FT01`, one-byte kind (1 initiation, 2 response, 3 protected transport), one-byte mode (1 GMAC, 2 GCM), and two zero reserved bytes. Handshake messages end in a 16-byte truncated HMAC-SHA256 admission tag. For the initiation only, an eight-byte big-endian Unix-nanosecond timestamp follows the kind prefix and precedes the Noise message; this MAC-authenticated timestamp permits stale initiation rejection before Noise. The independent admission key is HMAC-SHA256 keyed by the link PSK over a protocol label, mode, initiator static public key and responder static public key; the response tag also covers the exact initiation including its tag. Both peers verify this tag before Noise processing or charging the admission budget. The tagged initiation is 144 bytes and the tagged response is 88 bytes. The initiation contains an encrypted copy of the outer timestamp (which must match) and a random nonzero 64-bit process instance ID. The response contains an encrypted random nonzero 64-bit session ID and the responder process instance ID. Both integers are big-endian. The response proves possession of the responder static key and PSK. On the responder the first authenticated transport frame (including an empty keepalive) confirms the pending keys before they replace an established session. An authenticated initiation alone does not change the active keys or endpoint.

Each protected datagram contains the eight-byte prefix, eight-byte session ID, eight-byte counter and complete FEC datagram, followed by the 16-byte GCM authentication tag. In GCM mode the FEC datagram is ciphertext and the 24-byte header is associated data. In GMAC mode the header and plaintext FEC datagram form the associated data with empty encrypted plaintext. The AES-GCM nonce is four zero bytes and the big-endian counter. Separate fresh Noise directional keys and mode-bound handshakes prevent cross-direction, cross-mode and restart nonce reuse. Counters start at one and are reserved immediately before actual send calls, including retries, with a shared allocator across data/parity, reports and keepalives. Each receive key has its own 32,768-bit (4 KiB) replay window. Sequence bounds, old packets and duplicate counters are checked cheaply, then the tag is verified before advancing replay state or delivering a packet.

The initiator retransmits an identical handshake every two seconds for up to 20 seconds, then uses a fresh ephemeral. The responder verifies the admission MAC, then rejects timestamps at or below the confirmed or pending timestamp and keeps a bounded FIFO of the last 256 processed admission tags across expiry. Eligible Noise reads are limited to four per second, including failed reads. Invalid MACs and stale or cached replays do not charge the limit. When a candidate arrives inside the limit, the responder retains only the MAC-verified initiation with the highest timestamp. The next available slot processes that candidate, on packet arrival or the 250 ms control ticker. This preserves the work bound and lets a newer initiation reconnect after a hub restart despite a stream of older captures. Replayed packets cannot displace a newer waiting candidate. The responder keeps only one pending response and retransmits it on a duplicate of that initiation before the replay checks. Confirmed initiation timestamps are monotonic while a session is live; expired pending attempts cannot permanently advance this watermark. If a client restarts after its clock moves backward, it may have to wait for the hub's current key to expire. Either restart derives fresh keys. Both peers send empty authenticated keepalives at five-second intervals. The initiator rekeys at two minutes, when either counter reaches 2^30, or after 15 seconds without authenticated receive traffic. The hard key lifetime is four minutes and no send can exceed 2^32-1 counters. Old confirmed keys overlap for at most 20 seconds within the hard lifetime if the peer process instance is unchanged. A new peer instance retires old keys immediately and clears the FEC block state while retaining cumulative counters. Old or reordered packets cannot move the endpoint; only a new-high authenticated counter under the current session can do so. The initiator returns to its configured rendezvous when the current endpoint is unresponsive.

Run the isolated Linux integration with `bench/tun-loopback.sh LINUX_BINARY IMAGE` (image requires iproute2, Python and ping; see script). The production path benchmarks, TUN offload investigation and homenet deployment remain separate acceptance steps in issue #50.

### Pacing: `-pace RATE`

`-pace 500M` spaces the FEC packets an encode loop sends at a ceiling of 500 Mbit/s (`k`, `M`, `G` suffixes; issue #24). Without it, a read batch's data packets and a block's parity leave back to back at line rate. A vCPU that stalls and then reads its backlog sends bursts of up to ~2 Gbit/s over 10 ms, even behind a 300M shaper. With it, packets wait in a queue in fecfwd and leave through a token bucket at the ceiling, with `-pace-burst` bytes of credit (default 16 KiB). Default off.

- **Choosing the rate.** Set it to what the path downstream takes: the rate of the shaper in front of WireGuard, plus room for parity (adaptive FEC can roughly double the rate at peaks), below the bottleneck link. Packets are charged as IPv4 packets: inner length, plus `-k`'s largest overhead (18 bytes), plus 28 bytes of IPv4/UDP headers.
- **The ceiling is per encode loop, not per link.** Each client, and each server session, has its own bucket, so legs that share a bottleneck (two hubs sending to one spoke) can together send the sum of their ceilings. In practice the bursts come from each host's own scheduling, and two hubs rarely burst at once. On the 2026-12-11 hub traces, paced at 500M per hub and merged on the wall clock:
  - Of vsjc's 10 ms bins above 400 Mbit/s (4,757 in the hour), vlax was above 400 Mbit/s too in 22 (0.46%). Above 250 Mbit/s: 86 of 11,739 (0.73%).
  - Over 100 ms bins the two were never both above 400 Mbit/s, and both above 250 Mbit/s in 7 bins of the hour.
  - Those rare coincidences are where the combined peaks come from: 1,008 Mbit/s over 10 ms and 884 over 100 ms. Time with both together above 500 Mbit/s drops from 17.0 s to 3.5 s in the hour (10 ms bins).
  - Splitting the link statically (250M per hub) is worse on this traffic: each hub queues past `-pace-delay` and escapes thousands of times.
  - So the ceiling is per hub, and a combined or coordinated limit is left for later if needed. `fectrace pace` takes all parts of each stream (rotated parts of one stream are joined and paced as one leg) and, with several streams, reports the legs' combined peaks, and with `-spoke RATE` how long they exceed the shared link.
- **Bounds.** A packet that has waited `-pace-delay` (default 100 ms) leaves at once, above the ceiling. So does what the queue holds beyond `-pace-max` (default 8 MiB). These are *escapes*. They take no credit from later packets, and they are counted. Nothing is dropped. The bounds are targets: a process stalled longer than `-pace-delay` sends late.
- **Stats.** The `-stats` line gains `pace sent N wait avg/max late N escapes N (age N) excess N pkts N bytes`. `wait` runs from entering the queue to the start of the send call that sends the packet (or gives up on it), so slow send calls and stalls count. `late` counts waits over `-pace-delay`.
- **Scope.** FEC blocks and the adaptive controller are unchanged; only send times move. Any OS (no qdisc needed).

`fectrace pace TRACE...` replays the packets of TX traces through the pacer with the same flags, in the same syntax (`-pace 500M`, the default), one pacer per trace. It charges what the live sender charges, so it makes the same decisions. It reports bytes per 10 ms (fixed bins and a sliding window) before and after, in wire bytes, plus waits to release and escapes. `-limit RATE` sets the rate it counts bins over; it defaults to the ceiling.

#### Pacer observations: `-pace-obs`

`-pace-obs` (needs `-pace`; issue #44) measures where a packet's wait comes from. Default off. It adds to the stats line ` | paceobs released credit N age N size N ... sched-latency(all goroutines) p99 ... max ...` and to `-status` the cumulative `pace_credit_pkts`, `pace_age_pkts`, `pace_size_pkts` (released packets by reason), `pace_late_pkts`, `pace_backlog_ns` (time a queue was non-empty) and `pace_clipped_bytes` (credit lost to the burst cap while packets waited). With `-trace` too, each paced TX stream is written as trace format version 2 with its pacer settings in the header, and records every enqueue (ordinal, charge), release (count, escapes), send call (count settled, duration, outcome) and loop phase (wait with its deadline, processing, release, flush, error sleep), at exact ns. Streams without `-pace-obs` stay version 1, unchanged.

`fectrace pacelat TRACE...` reads those streams, replays the same pacer over the recorded enqueues as the ideal, and splits each packet's wait W = settle − enqueue into Q (ideal release − enqueue: the pacer's own), L (actual − ideal release: the loop's lateness, signed) and F (settle − release: the send call). It reports late packets (W > `-pace-delay`) as ideal-, service- or writer-late, release reasons actual against ideal, and where L > 0 fell by loop phase (a wait's part past its read deadline is split out: *oversleep* when the read returned on the deadline, *late-wake* when it returned data, an error or a close; the stats line counts both the same way; a deadline 4.29 s or more away isn't split on either side). Only the verified prefix of a stream is analysed: a gap, suspend, clipped record, missing part or broken invariant (an ordinal or time that goes back, a send call before its packets' release) cuts it, and a packet whose ideal release is at or after the cut is left out. The live and offline late counts are compared only over stats intervals in which exactly one paced loop was registered throughout.

`-pace` used to set `SO_MAX_PACING_RATE` and left the spacing to the kernel's `fq` qdisc (issue #16). That is gone. A burst over the cap waited in `fq` up to its `flow_limit`, 100 packets per flow by default, and `fq` dropped the rest. The queue is now in fecfwd, bounded by time and bytes, and nothing is dropped.

On Linux the FEC socket also has `IP_RECVERR`, so a packet the qdisc drops fails its send with `ENOBUFS` (counted, and the packet dropped) instead of vanishing. On an unconnected socket that also queues every ICMP error the socket gets, charged to its receive buffer, and leaves it pending for the next send or receive call: fecfwd drains the queue whenever a call reports one, and sends again a packet whose send failed with an ICMP error class (it was for an earlier packet).

### Client receive pipeline: `-pipeline 2|3`

By default each direction of fecfwd is one goroutine, so it runs on one core at most. `-pipeline` (client only; issue #46) splits the client's decode direction, server → local WireGuard, which carries the client's downloads. `3` runs reader (recvmmsg) | decoder | writer (sendmmsg to WireGuard) as three goroutines. `2` runs reader+decoder | writer. Default `off`. There is still a single ordered decoder, and the wire format, FEC, reports, traces and counters are unchanged. Stages pass whole batches through bounded queues (8 read batches, 16 messages of up to 64 packets). The stats line adds ` | pipe bufs N free N slots-queued N msgs-queued N`. A buffer the decoder lets go of is reused only after the writer has sent every packet that may point into it.

On dhsn (4× Cortex-A53, wired laptop → router, obfs on), it raised the decode direction's saturated throughput from 263–266 to 357–388 Mb/s of UDP (20:0), and TCP from 241–255 to 298–372 Mb/s. `2` matched `3` in throughput, and cost less: at a fixed 200 Mb/s, CPU per packet rose 40% (`3`: 60%). Read → send-call delay p50/p99 went from 0.03/0.23 ms to 0.13/0.92 ms (`3`: 0.96/5.75 ms). At saturation `3` keeps its writer queue full, about 17 ms; `2`, 2.85 ms. So on a router use `2`.

On one core, it gains nothing. In a loopback load test on four arm64 cores (M-series, 20:0, 1300 B; delivered packets/s, 2 runs each), the inline loop reached 0.91M on 4 cores. `-pipeline 2` reached 1.10–1.12M and `3` 1.07–1.10M; on 1 core all three were at 0.91–0.95M. The pipeline costs latency and CPU. At a fixed 500k packets/s on 4 cores, CPU rose from 58% to 67–68%. Each packet's read → send-call delay went from 14 µs at the median to 229–327 µs (p99 0.8–1.0 ms): the writer sends in large batches and its queue stays near full. `-pipe-prof` (test only) locks each stage to a thread and adds to the stats line: per stage, CPU and its time waiting for input, blocked by the next stage, and in I/O; handoff delays; queue high-water marks (batches, messages, bytes, retired buffers); and read → send-call latency p50/p99/max. It doesn't affect throughput evenly: it slowed the inline loop by 6–8% and sped up the pipeline by 7–20%, while adding about 20 points of pipeline CPU.


### Encode pipeline: `-pipeline-tx 2|3`

`-pipeline-tx` (client and server; issue #46) does the same for the encode direction, local WireGuard → wire: on a server, every session's downloads to its spoke. `2` runs reader+encoder | writer, `3` reader | encoder | writer. Default `off`. The encoder (blocks, parity, `-shorteps`) is unchanged and single-threaded; its writer hands packets off in order to the writing stage, which wraps them (`-k`) and sends them. A buffer the encoder releases is reused only after the writing stage has sent every packet that may point into it. `-status` counts are measured to the handoff, with the `-k` overhead charged as inline. A reaped session sends nothing more: what it had queued is dropped.

**Unpaced only.** A pacer in front of the handoff would pace the handoff, not the wire, so `-pipeline-tx` refuses `-pace` and `-pace-obs` until the writing stage owns the pacer. It also refuses `-trace`. On a 4-core A53 acting as a hub, `2` raised UDP delivery from about 390 to 490 Mb/s and TCP at 20:10 from about 180 to 238 Mb/s. `3` was no faster, and its queue delay is not measured yet, so start with `2`. On 1–2 vCPU VPSes it only adds CPU (+10–25% per packet).

### Segmentation offload to WireGuard: `-gso`

`-gso` (Linux 4.18+, client and server; issue #46) sends the decoded packets to local WireGuard with UDP segmentation offload. A batch to WireGuard is mostly runs of equal-size packets to one address. Each run, up to `-gso-limit` packets (default and most 64) and 64 KiB, goes to the kernel as one datagram that it splits back into the same packets. So the send path runs once per run, not once per packet. WireGuard receives exactly the packets it would without `-gso`, in the same order. Default off. It works with `-pipeline`. Startup refuses `-gso` on a kernel without UDP segmentation; if the kernel later refuses a group, fecfwd logs it once and sends plain packets from then on. The stats line adds ` | gso pkts N sends N grouped N`, plus ` OFF` once it has turned itself off.

It helps only when packets arrive in bursts, which is when a line is saturated. Behind a smooth shaper, batches hold a packet or two and there is nothing to group. On a 4-core A53 spoke receiving an unshaped line (20:0, 1300 B, about 680 Mb/s offered), inline delivery rose from about 330 to 420–500 Mb/s, with no more client CPU; `-pipeline 2 -gso` reached about 490 Mb/s. On the same router behind a 200 Mbit/s shaper it changed nothing.

### Status file: `-status FILE`

`-status FILE` (issue #30) rewrites `FILE` every 100 ms with one `key=value` line for a shaper controller to poll. The line goes to a temp file in `FILE`'s directory and is renamed over `FILE`, so a reader sees a whole line, either the new one or the previous one. A goroutine writes it from atomics and a short-held lock, so a slow reader or disk doesn't hold up packets. fecfwd exits if the first write fails; after that, a failed write is logged once until one succeeds.

- `start`: the process start, Unix ns. `seq` counts writes from 1, and starts over with a new `start` after a restart. `time` is the wall clock of the write, Unix ns.
- Counters for what this end sends. They cover the whole process and only grow: a reaped session's packets stay counted, as in the stats line.
  - `data_pkts` and `data_bytes`: every datagram read from local WireGuard, and its bytes. Datagrams that aren't encoded count too: empty ones, ones over `-maxpkt`, and ones that arrive before a client knows its server. An oversized datagram that is truncated counts the bytes read, at most the read buffer. The stats line's `encoded` counts only the packets encoded.
  - `wire_pkts` and `wire_bytes`: FEC packets, data and parity, charged as `-pace` charges them: the inner length, plus `-k`'s largest overhead with `-k`, plus 28 bytes of IPv4/UDP. They are counted when the packet enters the pacer's queue, or goes to the writer without `-pace`. The counts are published before any send call that could block, including the writer's flush when its buffer fills mid-batch, and a retried send is not counted twice. Reports are not included.
  - `eps_wire_bytes` (issue #40): of `wire_bytes`, the parity packets a block carries only because of `-shorteps`. For a short block whose `-shorteps` bound exceeds the parity it would otherwise get (proportional, with `-minpar`), those are the extra packets. They are charged the same way and at the same moment as `wire_bytes`, and the two are updated and read together, so between any two lines 0 ≤ Δ`eps_wire_bytes` ≤ Δ`wire_bytes`. It is 0 without `-shorteps`, without adaptive FEC, for full blocks, and when the bound adds nothing. Server and client count the same way.
  - `parity_pkts`: parity packets.
  - `m_sum`: each block's parity count summed over its data packets, so `m_sum / data_pkts` is the mean m per data packet.
  - `escapes` and `excess_bytes`: the pacer's, as in the stats line.
- Gauges:
  - `sessions`: live encode loops; one on a client.
  - `pace_queue_bytes`: bytes queued in all the pacers.
  - `pace_queue_age_ns`: the age of the oldest queued packet, 0 when every queue is empty. Each loop publishes what stays queued after every release, before it hands the released packets to the socket. The age is measured to the write, so a blocked send or a stalled loop shows a growing age.
- Parity target (issue #42), in parity shards per full block of `par_k` data packets:
  - `par_target`: with adaptive FEC (`-f k:min:max`), the highest current target across live encode loops, each taken at the line's time as the encoder would at that moment (the configured max while a session's reports are missing or stopped). With no encode loop it is the configured max, so startup and a new session read conservatively. With fixed FEC (`-f k:m`) it is m, including 0. A block already open may use a different value: it is a snapshot, not a record of each block.
  - `par_k` and `par_max`: the profile, `k` and the configured max (adaptive) or m (fixed, including 0).

Between two lines with the same `start`, `Δwire_bytes / Δdata_bytes` is fecfwd's own expansion over WireGuard's datagrams. #30's controller divides wire bytes by the HTB class's bytes instead, so its E also includes WireGuard's overhead. `Δ(wire_bytes − eps_wire_bytes)` gives E without `-shorteps` parity.

### Adaptive FEC: `-f k:min:max`

`-f 20:5:10` lets this end pick m per block between 5 and 10 from the loss the other end measures; `20:10` is the same as `20:10:10` (fixed). Design and reasoning: [issue #1](https://github.com/sharneng/fecfwd/issues/1).

- Every receiver (any version from this one on, adaptive or not) sends a 7-byte report back about every 100 ms while packets arrive: its cumulative `expected`, `lost` (net of late) and `unrecovered` counters. Older versions drop it (too short for them); without `-k` they count it as `bad`.
- There is one target, `-target` (default `0.1`, in %): at most that share of data lost after repair. Each lost packet is a TCP resend end to end, and TCP slows down on loss: for classic TCP at 200 ms round trip, ~2 Mbit/s per connection at 0.1 %, ~0.7 at 1 %. A stricter target picks more parity, never beyond max (at 5 % loss, k = 20: m 5 at 0.1 %, 6 at 0.01 %). The sender keeps a loss estimate that rises within ~200 packets and falls with a 10 s time constant, and picks the smallest m that meets the target under random loss at that estimate, with no extra margin. If the peer reports more unrecovered loss than the target (bursts), a floor raises m by one at a time; it decays by one per 10 s.
- m is chosen when a block closes, so it uses the latest report. If the target is 0 when a block opens, the block is one packet with no parity, as with `-f k:0`.
- A short block (closed by the timeout with fewer than k packets) gets at least `-minpar` parity packets (default 2 here), capped by max, when it gets any: m = max(⌈t·k/bk⌉, min(N, max)) for target t. The target is a mean over all traffic and understates the risk to a block of one or two packets, which in the traced daytime loss were most of the failed blocks (issue #16). Full blocks and target 0 are unchanged. The cost: every short block pays N parity packets even at low loss, and at t < N a block of k−1 gets N while a full block gets t. `-minpar 0` is the proportional rule alone. With fixed `-f k:m` the default is 0; a value given applies there too (m is the cap).
- `-shorteps P` (adaptive only, off by default; issue #31) adds a lower bound for short blocks that get parity: at least mε(k), the fewest parity packets with which a block of k data packets fails (loses more than m of its k+m) at most P% of the time at the measured loss, capped by max. So m = max(⌈t·k/bk⌉ with the `-minpar` floor, mε(k)): it only ever adds. The goal counts failed blocks, unlike `-target`, which counts data lost. The bound needs a valid estimate: none until a report after the first (or after a gap of 2 s) carries a loss sample, and none for a block that closes more than 2 s after the last report. The parity target t is read as before. Traces record the bound in force in each block-close record (`fectrace dump` shows it as `bound`). Under random loss the bound binds well past the smallest blocks: at 16.7% loss and P = 0.1, it is 3, 4, 5, 6 for k = 1–4 and 12 for k = 18, where the full-block target is 12.
- Sends max until the first report arrives, then starts halfway between min and max (rounded up: m 5 for `20:0:10`, 8 for `20:5:10`) and adapts from there: up within a few reports, down with the 10 s time constant. Goes back to max if no report arrives for 2 s (older peer, or reports lost). So max is never exceeded and is the fail-safe: set it to the fixed value you would use otherwise. More parity can't fix congestion loss; the cap keeps adaptation from adding more load than the fixed setting would.
- With `min < max` the stats line adds, since the previous line and per data packet sent: `fec m` (average m), `at-min` and `at-max` (% of packets). Often at max: raise max, or the path is congested. Rarely near min: raise min.
- Simulated (60 s at 5,000 packets/s after a 60 s warm-up; `TestAdaptClosedLoop`), `20:0:10` against fixed `20:10`: clean path m 0; 1 % random loss m 2.3, residual 0.011 %; 5 % m 5.6, residual 0.016 %; 15 % m 10 (the max), residual 0.11 % as fixed; ~2 % loss in 2-packet bursts m 6.5, residual 0.05 % (fixed 0.006 %).

## How it works

- Data packets go out at once. Parity follows when a block has k packets, or when the timeout closes a short block (which then gets proportionally fewer parity packets, but at least `-minpar`). Nothing waits for FEC unless a packet is lost.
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
| Ceiling | **87 Mbit/s** | **~250 Mbit/s** (~236 with `-k`) | |

## Memory

The decoder keeps a packet's buffer only while its block is incomplete: a finished block gives its buffers back at once and keeps just a 256-bit mask of the indices it has seen, so late packets still count as duplicates. The decoder tracks the last 4,096 blocks (~320 KB per decoder: one per client, one per server session); a packet more than 2,048 blocks behind the newest is dropped as `stale`. With `-f k:0` a block is one packet, so that is the reordering tolerance: ~200 ms at 100 Mbit/s. Up to v0.1.1 it was 512 blocks, only 256 packets with `k:0`. A block still incomplete 64 blocks later gives up its buffers too; its late data packets are still delivered. Reed-Solomon's inversion cache is off: it keeps one matrix per loss pattern ever seen and never evicts, which grew without bound under real loss (64 MB in 4 minutes at 20 % loss). Without it, rebuilding costs about 20 % more per lost packet in a microbenchmark, but under load the decoder's CPU still went down (less GC work).

Decoder RSS, same loopback roles as below, measured 2026-12-06:

| Where | Load | Before | After |
|---|---|---|---|
| GL-MT5000 | 100–200 Mbit/s, no loss or 15 % loss, 15 s | 48–83 MB | 10–11 MB |
| GL-MT5000 | 100 Mbit/s, 20 % loss, 120 s | 134 MB | 11 MB (0.9 MB live heap) |
| linux/arm64 container, Apple M-series | 100 Mbit/s, 20 % loss, 240 s | 205 MB and rising | 12 MB, flat |

On the MT5000, CPU, the ~250 Mbit/s ceiling and residual loss were unchanged (within run-to-run noise).

Without assembly (MIPS, or `-tags noasm`), reedsolomon builds a global 32 MB two-byte multiplication table the first time a codec with fewer than 20 shards in all is used, and a short block (closed by the timeout) has fewer. fecfwd turns that table off on every codec it makes (`noTable16`, which sets the library's private `skip2B` flag; `TestNoTable16` fails if a newer reedsolomon drops it). Short blocks then cost about twice as much maths there, which only matters at low rates, where CPU is plentiful. Pure-Go build, 10 Mbit/s with 10 % loss: RSS 46–51 MB → 12 MB, live heap 32.6 → 0.7 MB.

## Obfuscation (`-k KEY`)

Not encryption (the payload is already WireGuard ciphertext); it hides the fixed bytes and sizes. Each wire packet gets a random 2-byte salt; the first 24 bytes (fecfwd's header and WireGuard's own 16-byte header) are XORed with SHA-256(key | salt), precomputed for all 65,536 salts at start-up (under a second on an A53); 0–15 random bytes of padding follow, with their count masked in the last byte. A packet that doesn't unmask to a valid type is dropped before any session is created. Both ends need the same key; without `-k` the wire format is plain. Cost on the MT5000: 5–10 % more CPU, ceiling ~236 instead of ~250 Mbit/s.

With `-wire-gso` (issue #52), the padding length is chosen per run instead of per packet: consecutive packets of one inner size to one address keep one length, so the run has one wire size and UDP segmentation offload can group it. A new length is drawn when the size or the address changes, or after a run as long as one group can be (`-gso-limit` packets, at most 64 KiB). The salt, and so every masked byte, still changes per packet; sizes still vary, but from run to run rather than from packet to packet. Without `-wire-gso`, the padding stays per packet. If the kernel refuses a group and `-wire-gso` turns off, the padding goes back to per packet. The wire format is the same either way (the receiver reads the length from each packet), so only the sender needs this build. `-pace` and `-status` keep charging each packet the worst-case overhead (18 bytes), not its actual padding. `-trace` records each packet's actual padding, so a trace's wire lengths and wire-byte totals are the real ones. `fectrace pace` simulates the pacer with the same worst-case charge. TUN mode doesn't support `-k` yet.

## Packet traces (`-trace DIR`)

For measuring a path's loss and replaying it against other FEC settings (issue #14). Each end writes one record per packet sent and received, plus block closes, `m` changes, loss reports and events, as 16-byte records (no payload): 32 B per packet (16 at each end), so ~0.5 GB/day per direction at a steady 2 Mbit/s of 1300-byte packets. Files are `DIR/trace-LEG-PEER-DIRECTION-tx|rx-UTC.bin`, one per stream per hour; compress closed ones (`zstd` shrinks them 2–3×) and copy them off whenever convenient.

- `-trace-leg NAME` (default: the host name) labels the leg on both ends' files so they can be paired; give both ends the same name.
- Recording never blocks forwarding: records go into a process-wide buffer (`-trace-buf`, default 2 MiB) written out by one goroutine every 2 s. If the buffer is full, records are dropped and a `gap` event says how many and for how long. Below `-trace-min-free` (default 1 GiB) free in DIR, tracing suspends and later resumes (`suspend`/`resume` events). Gap and resume events carry the interval they cover, even across the hourly file change. A file proves recording only up to its `close` or `part-end` record, or up to the next file's start when the writer vouches in that file's header that it wrote every record of the previous one (`prev_records`, the count) and the previous file still holds exactly that many whole records (a truncated copy gets no such credit). A file the writer failed to write (create or write error) is abandoned with neither, so it proves nothing past its last record on disk, and the stream moves on to a new file. `join` never judges a packet outside the proven coverage. SIGTERM and SIGINT flush and close the files.
- Cost: no allocations; one clock read per send call or receive batch, not per packet. Per record, ~9 ns sent / ~12 ns received on an M-series Mac, ~81 / ~135 ns on a GL-MT5000 (Cortex-A53). End to end on the MT5000 at 100 Mbit/s (~14k packets/s each way), tracing adds about 1 point of a core to each end (encoder 44.5 → 45.7 %, decoder 31.7 → 32.5 %). Off (no `-trace`): nothing measurable.

`fectrace` (`go install github.com/sharneng/fecfwd/cmd/fectrace@latest`) reads them:

```sh
fectrace ls trace/*.bin                      # the streams found, their spans and gaps
fectrace dump FILE                           # one file as text
fectrace join trace/*.bin                    # pair each direction's TX and RX and classify every packet
fectrace stats -window 10m trace/*.bin       # join, plus a table per window
fectrace join -csv packets.csv trace/*.bin   # one row per packet sent, for simulation
fectrace floor -n 0,2,3 -min 0,2 -eps 0,0.1 trace/*.bin # join, then replay it with parity floors, minimum targets and -shorteps goals
fectrace ctl trace/*.bin                     # replay the adaptive controller over the recorded reports, checked against the recording
fectrace rise -episode FROM/TO trace/*.bin   # loss episodes: how long until parity reached max, and what a faster rise could recover
fectrace cap -episode FROM/TO trace/*.bin    # more parity: forced counts in the episodes, other maxima all session, wire load
fectrace target -tie-shorteps trace/*.bin    # other loss targets (and -shorteps): loss outside episodes, wire, by block size, windows, runs
fectrace pacelat trace/*.bin                 # -pace-obs streams: each packet's pacer wait split into the pacer's, the loop's and the send call's
```

`join` pairs a TX stream with the RX stream of the same leg and direction automatically, and only when exactly one candidate has ≥ 99 % of its received IDs among the packets sent; otherwise it reports the ambiguity, and `-pair TX=RX` (set IDs from `ls`, or unique substrings) names the pair, still verified. Each packet sent is `delivered`, `late` (after the decoder gave up on its block), `lost`, `send-failed` (the send call failed: not line loss) or `unknown` (the receiver wasn't recording when it would have arrived, plus `-grace`, default 2 s; e.g. a killed or truncated trace). Line loss is lost / (delivered + late + lost); the FEC figure counts data packets whose block got fewer than k packets, over blocks whose every packet has a TX record (k and m from the block's close record) and none unknown. Clocks needn't agree: the delay floor and drift are fitted from the data, and delay variation is relative to them.

`floor` replays each joined direction as if the sender had used `-minpar N`: every judged block shorter than k that has parity gets `max(m, min(N, mmax))` parity packets (k and mmax from the header's `-f`), and the blocks are judged again. `-min L` also replays an adaptive minimum target of L (as `k:L:max`). At target 0 the encoder sends each data packet as a block of its own; at a positive target it collects them into blocks of up to k, closed by `-timeout` (give the sender's; default 4 ms). So runs of zero-target blocks are first re-formed that way from their send times; then each block gets at least `⌈L·k/bk⌉` parity, and the floor applies to every short block. Block counts are of the replayed blocks. The controller's own reaction to a setting isn't replayed. Recorded packets keep their recorded outcomes. The added packets were never sent, so their outcome is **modeled**, three ways: `both-lost` (lost only if the block's last packet and the next packet sent were both lost), `either-lost` (lost if either was), and `chain` (a two-state chain continuing from the block's last packet, P(lost after lost) and P(lost after delivered) measured per minute over recorded packets sent within 1 ms of each other; expected values). Each state's estimate needs 100 transitions out of it in its minute, else the session's are used; where the session has too few too, the added packets count as lost, and the `fallback` column counts those blocks. Per floor and model it reports the parity bytes added as a share of data bytes, unrecovered data packets, failed blocks, and blocks saved, per session and totalled per leg. N = 0 must reproduce `join`'s figures, and does. It can't see loss that the extra parity would itself cause.

`-eps P` (in %) also replays `-shorteps P` with each setting: the sender's own loss estimator runs over the reports it recorded (`report-rx`), and each short block that closed with a valid, fresh estimate gets at least mε(k) at that estimate. Those reports come from the recorded run, so the replay can't show how the extra parity would have changed later reports or the sender's queueing. With any `-eps` above 0 the per-leg totals add a table by block size (chain model): blocks, raised, failed blocks, unrecovered data and added bytes as replayed; then, for the blocks that closed with a live estimate only, their replayed failed blocks and unrecovered data next to what the loss model expects for them at that estimate. Under `-min`, a re-formed block's estimate is read where the encoder would close it: at its k-th packet, else at the timeout. Totals sum each setting and model over the sessions that replayed it, and say so when that isn't every session.

`ctl`, `rise` and `cap` (issue #33) replay the adaptive controller itself: its loss estimator, `pick`, burst floor, report-gap rule and `-shorteps` table run over the reports the sender recorded (`report-rx`), and each block gets the m the controller would have given it at its open and close. `-minpar` (default 2) gives the sender's, which the trace header doesn't record. A trace that starts mid-session is seeded at the m of its first adapt record, and counted from its sync point: the first report at least `-warm` (2 m) in after which the replay's m matched the recorded m for `-quiet` (10 m). From there `ctl` checks every report's m, every recorded m change, and every block close's m and bound against the recording. `rise` and `cap` run only on a leg whose replay matches at least 99.5 % of reports, of recorded m changes, of block closes' m, and of the block closes where a `-shorteps` bound applies (either side above 0); a run with no recorded changes or no bounds passes those parts. Each `-episode FROM/TO` (RFC 3339; TO may be a time of day on FROM's date) marks a loss episode.

`rise` finds, per episode, the loss onset (the first 1 s from `-onset-lead` 30 s before the episode at least `-onset-rise` 10 points and `-onset-ratio` 1.5× above the minute before, over at least `-onset-pkts` packets), the first eligible loss sample after it (at least `-min-shards` 100 expected shards, above the estimate), and the first full block closed at max after that, labelled when the controller was already at max or never got there. It splits the episode's recorded unrecovered data at those times, and gives the best case for any faster rise: every block with parity from the eligible sample to the episode's end at max.

`cap` forces parity counts (`-forced`, default 20,25,30,40) on the full blocks in the episodes' minutes, by local loss (±0.5 s, 5 % bands): failed blocks with the random-loss expectation beside them, and unrecovered data and added bytes; then replays the controller with other maxima (`-caps`, same default; with `-rise P` also a faster rise, a sample of at least `-min-shards` shards P points above the estimate setting it) over every block from the sync point, in the episodes and outside. A block given fewer parity than it had keeps its first ones (any of the 255 shard positions). A block whose zero-target decision would change under any candidate is excluded for all of them and the control (it would have been grouped differently), keeps its recorded traffic, and is counted: every candidate is compared with the control on the same blocks. Each leg skips a candidate below its adaptive minimum or with more than 255 shards. The candidates' added wire bytes are put at each block's close, against the recorded wire load per 10 ms, 100 ms and 1 s (max and p99.9), per leg and for both legs together (the other as recorded), with failed blocks, unrecovered data and added bytes in the episodes and outside; each is gated against the replayed recorded maximum (the control): unrecovered data down at least 25 % and 0.05 points, added wire bytes at most 10 % of the leg's, 1 s p99.9 at most 450 Mbit/s, no 100 ms window above 500 Mbit/s that wasn't above it as recorded, and both legs' seconds above 300 Mbit/s at most 1.5× the recorded. Added shards' outcomes are modeled three ways: `chain-60s` (as `floor`'s chain), `chain-episode` (inside an episode, the chain fitted over the episode's packets) and `pessimistic` (each state's highest of the window's, the pair's and the episode's fits); the gates use `pessimistic`, and a gain under `chain-episode` only is reported as inconclusive. All three are fixed-feedback estimates: the recorded reports drive the controller, so better repair can't change later reports' unrecovered counts, or the burst floor.

`target` (issue #36) replays the controller with other loss targets (`-targets`, %, default 0.1,0.3,0.5,1,2) and optionally other maxima (`-maxes`; default the recorded max). Every other setting is as the leg's trace header recorded it (`-f`, `-shorteps`; `-minpar` from the flag), unless `-tie-shorteps` sets each setting's `-shorteps` to its target. The target replaces the recorded one in both places the controller uses it: turning the loss estimate into m, and the burst floor's threshold. The estimate doesn't depend on the setting. So a mid-session trace seeds every candidate with the estimate the recorded controller is seeded with (from the recorded target and max), and each candidate picks its own m from it. The recorded setting is always replayed as the control.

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

All of it is a fixed-feedback estimate: later reports, and so the estimate and the burst floor, are the recorded ones whatever a setting would have changed. A setting that repairs less would see more unrecovered data in later reports; one that repairs more (such as `-shorteps` on a leg recorded without it), less. The replay can't tell which way the closed-loop result would move.

## Known limits

- IPv4 only.
- MIPS (e.g. a Ubiquiti ER-X, kernel 4.14): build with Go 1.27.2 or later (`go.mod` pins `toolchain go1.27.2`, so `go build` fetches it). Go 1.26.0 binaries crash there at start-up (`futexwakeup ... returned -89`). Without assembly the Reed-Solomon maths is plain Go. ER-X loopback (MIPS 1004Kc, 880 MHz, 1300-byte packets, % of one core): at 10 Mbit/s the 20:10 encoder takes 64 % and the decoder 38 % (44 % with 10 % loss, 0.17 % left unrecovered); UDPspeeder takes 60 % and 45 %. 20 Mbit/s passes without loss (UDPspeeder loses ~23 % there); both saturate around 30 Mbit/s. RSS 4–7 MB per process. Leave memory headroom on 256 MB routers: an ER-X with ~110 MB free ran out of memory (the OOM killer took tailscaled first) when two fecfwd test processes from before the fixes above ran beside its live services.
- Adaptive FEC can't tell congestion loss from random loss: on a path whose loss grows with the parity sent, it goes to max (simulated: same as fixed). Max is the guard.
- No authentication: without `-k` anyone can open a server session; with it, a random packet still passes about 1 time in 2,000 (WireGuard then rejects the payload). Sessions close after 10 minutes with no traffic either way (client data or reports, or WireGuard sending to the client).

## Build

```sh
go install github.com/sharneng/fecfwd@latest   # or, from a checkout:
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fecfwd-arm64 .
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fecfwd-mipsle .
go test ./...
go test -tags noasm ./...   # the pure-Go maths, as on MIPS
```
