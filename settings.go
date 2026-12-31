package main

// The command line, in two of its three phases (issue #92):
//
//	parse     arguments -> rawOptions: values as given
//	validate  rawOptions -> settings: checked, and everything derived from them worked out
//	start     settings -> a running process (main.go)
//
// Parsing and validating open nothing, start nothing and set no globals, so settings can be
// checked without running them. They may read key files. What depends on the machine (host names,
// the kernel's GSO, files to write, sockets) is found out in start.

import (
	"crypto/ecdh"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/flynn/noise"

	"github.com/sharneng/fecfwd/internal/pace"
)

// plainOptions are the options whose value is used as given.
type plainOptions struct {
	client, server  bool
	tun             string  // -tun: the interface, "" for UDP mode
	fec             string  // -f as given, for the trace header (parsed: settings.k, min, max)
	target          float64 // %, as given
	timeout         time.Duration
	stats           time.Duration
	drop            float64
	rcvBuf          int
	maxSessions     int
	maxSessionsIP   int
	sessionRate     int
	sessionBurst    int
	serverRXBytes   int
	steer           bool
	shortEps        float64 // %, as given
	peerMax         int
	reportClasses   int
	reportTarget    bool
	pipeProf        bool
	paceObs         bool
	status          string
	statusOptional  bool
	trace, traceLeg string
	traceBuf        int
	traceMinFree    int64
	tunUnsafe       bool
	tunPathMTU      int
	tunWireTrace    string
	tunTraceMax     int64
	pprof           string // only builds with -tags pprof have the option
}

// rawOptions is a parsed command line, unchecked.
type rawOptions struct {
	plainOptions
	flags                       *flag.FlagSet
	listen, remote, localPeer   string
	key, keyFile                string
	maxPkt, minPar              int
	pipeline, pipelineTx        string
	gso, wireGSO                bool
	gsoLimit                    int
	pace                        string
	paceDelay                   time.Duration
	paceBurst, paceMax          int
	tunKey, tunPrivate, tunPeer string // key files
	tunAlg, tunAllow            string
}

// settings is a validated configuration. It isn't modified once validate has returned it.
type settings struct {
	plainOptions
	listen, remote endpoint
	localPeer      endpoint     // -local-peer; unset: learn it
	k, min, max    int          // -f; fixed parity: min = max
	adaptive       bool         // min < max
	minPar         int          // -minpar, with its default worked out
	size           sizes        // from -maxpkt and, with -tun, -tun-path-mtu
	pipeline       int          // stages of the decode direction, 1: off
	pipelineTx     int          // stages of the encode direction, 1: off
	gsoTx, gsoRx   int          // most packets per GSO group to the wire and to local WireGuard, 1: off; gsoOn: the kernel can
	pace           *pace.Config // nil: off
	key            string       // the obfuscation key itself, from -k, -kfile or the preshared key; "": off
	tunAllow       []netip.Prefix
	tunKeys        *tunKeys // nil: not TUN mode, or -tun-unsafe
	keepLongRuns   bool     // -peer-max 0, given explicitly: the loss reports leave nothing out
	ignored        []string // options given that have no effect any more
}

// tunKeys authenticate a TUN link.
type tunKeys struct {
	mode byte
	own  noise.DHKey
	peer []byte
	psk  []byte
}

// conf is the running process's settings: set once by start, before anything reads it.
var conf *settings

// debugFlags and startDebug are set by pprof.go in builds with -tags pprof.
var (
	debugFlags func(*flag.FlagSet, *plainOptions)
	startDebug func(addr string)
)

// errHelp: -h was given; parseOptions has printed the help.
var errHelp = flag.ErrHelp

// errUsage: the mode or an endpoint is missing; the caller prints the usage.
var errUsage = errors.New("usage")

// parseOptions reads the arguments after the program's name. It has printed any error it
// returns, with the options' help, to out.
func parseOptions(name string, args []string, out io.Writer) (*rawOptions, error) {
	o := &rawOptions{flags: flag.NewFlagSet(name, flag.ContinueOnError)}
	f := o.flags
	f.SetOutput(out)
	f.BoolVar(&o.client, "c", false, "client mode: -l is where local WireGuard sends, -r is the server")
	f.BoolVar(&o.server, "s", false, "server mode: -l is the public FEC port, -r is local WireGuard")
	f.StringVar(&o.listen, "l", "", "listen address, host:port")
	f.StringVar(&o.remote, "r", "", "remote address, host:port")
	f.StringVar(&o.localPeer, "local-peer", "", "UDP client: authorized local sender and return destination, IPv4 host:port (empty: learn from valid local datagrams)")
	f.StringVar(&o.fec, "f", "20:10", "FEC for what this end sends: k:m (m=0: none), or k:min:max to adapt m to the measured loss")
	f.Float64Var(&o.target, "target", 100*defaultTarget, "with -f k:min:max: aim for at most this % of data lost after repair")
	f.DurationVar(&o.timeout, "timeout", 4*time.Millisecond, "close a partly filled block after this long")
	f.DurationVar(&o.stats, "stats", 0, "log counters at this interval (0: never)")
	f.Float64Var(&o.drop, "drop", 0, "TEST ONLY: drop this share of received FEC packets")
	f.IntVar(&o.rcvBuf, "rcvbuf", 4<<20, "socket receive buffer, bytes")
	f.StringVar(&o.key, "k", "", "obfuscation key; both ends must match (empty: plain wire format; with -tun, \"-\" derives it from the preshared key)")
	f.StringVar(&o.keyFile, "kfile", "", "read the obfuscation key from this file (keeps it out of ps)")
	f.IntVar(&o.maxSessions, "max-sessions", 32, "UDP server: maximum concurrent sessions, including those closing")
	f.IntVar(&o.maxSessionsIP, "max-sessions-per-ip", 8, "UDP server: maximum concurrent sessions per source IPv4 address")
	f.IntVar(&o.sessionRate, "session-rate", defaultSessionRate, "UDP server: new-session allocation attempts per second")
	f.IntVar(&o.sessionBurst, "session-burst", defaultSessionBurst, "UDP server: burst capacity for new-session allocation attempts")
	f.IntVar(&o.serverRXBytes, "server-rx-bytes", 32<<20, "UDP server: total open-block packet buffer budget, bytes")
	f.IntVar(&o.maxPkt, "maxpkt", defaultMaxPayload, "largest UDP payload forwarded, bytes; larger ones are dropped (both ends: the same)")
	f.BoolVar(&o.steer, "steer", false, "with -f k:min:max: steer the parity until the data lost after repair averages -target, instead of keeping it at most that")
	f.Float64Var(&o.shortEps, "shorteps", 0, "with -f k:min:max: give a short block at least the parity for at most this % of such blocks to fail at the measured loss, capped by max (0: off)")
	f.IntVar(&o.minPar, "minpar", -1, "parity floor for a short block that gets parity: at least this many parity packets, capped by max (-1: 2 with -f k:min:max, else 0)")
	f.IntVar(&o.reportClasses, "report-classes", 0, "ignored, and removed soon: the class report goes with every loss report, by the k that the peer reports")
	f.BoolVar(&o.wireGSO, "wire-gso", false, "group equal-size wire packets using UDP_SEGMENT (with -k, padding is chosen per run of equal-size packets, issue #52)")
	f.BoolVar(&o.gso, "gso", false, "send decoded packets to local WireGuard with UDP segmentation offload, grouping runs of equal-size packets (Linux 4.18+; helps on a saturated line, issue #46)")
	f.IntVar(&o.gsoLimit, "gso-limit", 64, "with -gso or -wire-gso: most packets per group (2..64)")
	f.IntVar(&o.peerMax, "peer-max", 0, "ignored, and removed soon: loss runs longer than twice the max that the peer reports, which no parity it can send repairs in full, are left out of the loss reports. Only an explicit 0 has an effect, for measurements: report all loss")
	f.BoolVar(&o.paceObs, "pace-obs", false, "with -pace: record pacer observations in -trace (fectrace pacelat) and add pacer counters to the stats line (issue #44)")
	f.StringVar(&o.pace, "pace", "", "pace the FEC sends at this rate ceiling, bit/s, e.g. 500M: the shaper's rate plus room for parity (empty: off)")
	f.DurationVar(&o.paceDelay, "pace-delay", 100*time.Millisecond, "with -pace: queue-age bound; a packet that has waited this long is sent at once, above the ceiling")
	f.IntVar(&o.paceBurst, "pace-burst", 16<<10, "with -pace: burst credit, bytes")
	f.IntVar(&o.paceMax, "pace-max", 8<<20, "with -pace: queue-size bound, bytes (beyond it packets are sent at once)")
	f.StringVar(&o.pipelineTx, "pipeline-tx", "off", "run the encode direction (WireGuard -> wire), client and server, as goroutines: off, 2 (read+encode | write) or 3 (read | encode | write) (issue #46)")
	f.StringVar(&o.pipeline, "pipeline", "off", "client: run the decode direction (server -> WireGuard) as goroutines: off, 2 (read+decode | write) or 3 (read | decode | write) (issue #46)")
	f.BoolVar(&o.pipeProf, "pipe-prof", false, "TEST ONLY: lock the client decode direction's goroutines to threads and add per-stage CPU and waits, handoff delays, queue high-water marks and read->settle latency to the stats line (issue #46)")
	f.BoolVar(&o.reportTarget, "report-target", false, "ignored, and removed soon: every loss report has the parity target (-status par_target, k, max)")
	f.StringVar(&o.status, "status", "", "every 100 ms, write counters as one key=value line to this file (temp file + rename; empty: off)")
	f.BoolVar(&o.statusOptional, "status-optional", false, "with -status: if the first write fails, log it and keep forwarding (and retrying) instead of exiting")
	f.StringVar(&o.trace, "trace", "", "write per-packet trace files into this directory (issue #14; empty: off)")
	f.StringVar(&o.traceLeg, "trace-leg", "", "with -trace: stable leg ID in file names and headers (default: host name)")
	f.IntVar(&o.traceBuf, "trace-buf", 2<<20, "with -trace: memory for trace buffers, bytes, process-wide")
	f.Int64Var(&o.traceMinFree, "trace-min-free", 1<<30, "with -trace: stop tracing below this much free space, bytes")
	f.StringVar(&o.tun, "tun", "", "Linux point-to-point IP TUN interface; one process per peer")
	f.StringVar(&o.tunKey, "tun-auth-keyfile", "", "32-byte binary preshared key for Noise IKpsk2")
	f.StringVar(&o.tunPrivate, "tun-private-key", "", "32-byte binary X25519 private key")
	f.StringVar(&o.tunPeer, "tun-peer-key", "", "32-byte binary X25519 peer public key")
	f.StringVar(&o.tunAlg, "tun-auth-alg", "gmac", "TUN protection: gmac or poly1305 (authenticated plaintext), gcm or chacha20poly1305 (encrypted); the ChaCha20-Poly1305 family suits CPUs without AES instructions")
	f.BoolVar(&o.tunUnsafe, "tun-unsafe", false, "TEST ONLY: permit unauthenticated TUN packets from a fixed UDP peer")
	f.IntVar(&o.tunPathMTU, "tun-path-mtu", 1500, "IPv4 WAN path MTU for TUN, including outer IP and UDP headers")
	f.StringVar(&o.tunAllow, "tun-allow-src", "", "comma-separated IPv4 source prefixes allowed from the peer (required on hub)")
	f.StringVar(&o.tunWireTrace, "tun-wire-trace", "", "optional CSV of authenticated wire counters, FEC IDs and I/O times; diagnostic overhead")
	f.Int64Var(&o.tunTraceMax, "tun-wire-trace-max", tunTraceDefaultMax, "with -tun-wire-trace: largest trace file, bytes; tracing stops there")
	if debugFlags != nil {
		debugFlags(f, &o.plainOptions)
	}
	return o, f.Parse(args)
}

// validate checks the options and works out what follows from them. The order of the checks is
// the order in which a command line with several errors reports them.
func (o *rawOptions) validate() (*settings, error) {
	s := &settings{plainOptions: o.plainOptions}
	var err error
	if s.localPeer, err = parseLocalPeer(o.localPeer, o.client && !o.server, o.tun != ""); err != nil {
		return nil, err
	}
	if s.k, s.min, s.max, err = parseFEC(o.fec); err != nil {
		return nil, err
	}
	s.adaptive = s.min < s.max
	if o.target <= 0 || o.target >= 100 {
		return nil, fmt.Errorf("-target %v: want a percentage between 0 and 100, e.g. 0.1", o.target)
	}
	// The wire packet (payload + 10, + 18 with -k) must fit in one UDP datagram.
	maxPkt := o.payload()
	if maxPkt < 1 || maxPkt > 65507-hdrLen-2-obfsOvh {
		return nil, fmt.Errorf("-maxpkt %d: want 1..%d", maxPkt, 65507-hdrLen-2-obfsOvh)
	}
	s.size = sizesFor(maxPkt)
	if o.server && o.tun == "" {
		if o.maxSessions <= 0 || o.maxSessionsIP <= 0 {
			return nil, errors.New("-max-sessions and -max-sessions-per-ip must be positive")
		}
		if o.sessionRate <= 0 || o.sessionBurst <= 0 || time.Duration(o.sessionBurst) > (1<<63-1)/workInterval(o.sessionRate) {
			return nil, errors.New("-session-rate and -session-burst must be positive, with a burst duration that fits in time.Duration")
		}
		if o.serverRXBytes < s.size.buf {
			return nil, fmt.Errorf("-server-rx-bytes must allow at least one %d-byte packet buffer", s.size.buf)
		}
	}
	if err := o.validateTun(s); err != nil {
		return nil, err
	}
	if s.pace, err = o.paceConfig(s.size.buf); err != nil {
		return nil, err
	}
	if s.pipeline, err = parseStages("-pipeline", o.pipeline); err != nil {
		return nil, err
	}
	if s.pipelineTx, err = parseStages("-pipeline-tx", o.pipelineTx); err != nil {
		return nil, err
	}
	if s.pipelineTx > 1 && o.trace != "" {
		return nil, errors.New("-pipeline-tx: not with -trace")
	}
	if s.pipelineTx > 1 && (o.pace != "" || o.paceObs) {
		return nil, errors.New("-pipeline-tx: not with -pace or -pace-obs (the writing stage doesn't own the pacer yet, #46)")
	}
	if (o.gso || o.wireGSO) && (o.gsoLimit < 2 || o.gsoLimit > 64) {
		return nil, fmt.Errorf("-gso-limit %d: want 2..64", o.gsoLimit)
	}
	if s.gsoTx, s.gsoRx = 1, 1; o.wireGSO {
		s.gsoTx = o.gsoLimit
	}
	if o.gso {
		s.gsoRx = o.gsoLimit
	}
	if s.pipeline > 1 && !o.client && o.tun == "" {
		return nil, fmt.Errorf("-pipeline %s: client only (-c) for now", o.pipeline)
	}
	if o.shortEps < 0 || o.shortEps >= 100 {
		return nil, fmt.Errorf("-shorteps %v: want a percentage between 0 (off) and 100, e.g. 0.1", o.shortEps)
	}
	if o.steer && !s.adaptive {
		return nil, errors.New("-steer needs adaptive FEC (-f k:min:max with min < max)")
	}
	if o.reportClasses != 0 && (o.reportClasses < 2 || o.reportClasses >= maxShards) {
		return nil, fmt.Errorf("-report-classes %d: want the peer's data packets per full block (its -f k), 2..%d, or 0 for off", o.reportClasses, maxShards-1)
	}
	if o.shortEps > 0 && !s.adaptive {
		return nil, errors.New("-shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss")
	}
	if o.peerMax < 0 || o.peerMax >= maxShards {
		return nil, fmt.Errorf("-peer-max %d: want 0..%d", o.peerMax, maxShards-1)
	}
	o.flags.Visit(func(f *flag.Flag) {
		switch {
		case f.Name == "peer-max" && o.peerMax == 0:
			s.keepLongRuns = true
		case f.Name == "peer-max" || f.Name == "report-classes" || f.Name == "report-target":
			s.ignored = append(s.ignored, "-"+f.Name)
		}
	})
	if o.minPar < -1 || o.minPar > maxShards {
		return nil, fmt.Errorf("-minpar %d: want 0..%d, or -1 for the default", o.minPar, maxShards)
	}
	if s.minPar = o.minPar; o.minPar == -1 {
		s.minPar = 0
		if s.adaptive {
			s.minPar = 2
		}
	}
	if o.listen == "" || (o.remote == "" && (s.tunKeys == nil || o.client)) || o.client == o.server {
		return nil, errUsage
	}
	if s.key, err = o.obfsKey(s.tunKeys); err != nil {
		return nil, err
	}
	if s.listen, err = parseEndpoint(o.listen); err != nil {
		return nil, err
	}
	if s.remote, err = parseEndpoint(o.remote); err != nil {
		return nil, err
	}
	if err := s.checkTunEnds(s.listen.known, s.remote.known); err != nil {
		return nil, err
	}
	return s, nil
}

// payload is -maxpkt. TUN's default fits the configured WAN MTU; explicit limits are validated.
func (o *rawOptions) payload() int {
	explicit := false
	o.flags.Visit(func(f *flag.Flag) {
		if f.Name == "maxpkt" {
			explicit = true
		}
	})
	if o.tun == "" || explicit {
		return o.maxPkt
	}
	overhead := tunOverhead
	if o.tunUnsafe {
		overhead = 0
	}
	return o.tunPathMTU - 28 - hdrLen - 2 - overhead - o.keyOvh()
}

// keyOvh is -k's worst-case growth of a TUN datagram (issue #52); 0 without -k.
func (o *rawOptions) keyOvh() int {
	if o.key != "" || o.keyFile != "" {
		return obfsOvh
	}
	return 0
}

// validateTun checks the TUN options and fills in the allowed prefixes, the keys and the buffer
// size.
func (o *rawOptions) validateTun(s *settings) error {
	if o.tun == "" {
		if o.tunKey != "" || o.tunPrivate != "" || o.tunPeer != "" || o.tunUnsafe || o.tunAllow != "" || o.tunAlg != "gmac" || o.tunWireTrace != "" || o.tunPathMTU != 1500 || o.tunTraceMax != tunTraceDefaultMax {
			return errors.New("TUN options require -tun")
		}
		return nil
	}
	if o.gso {
		return errors.New("-tun does not support local UDP -gso; use -wire-gso")
	}
	if o.tunUnsafe && o.key == "-" {
		return errors.New("-k - derives the key from the TUN preshared key: not with -tun-unsafe")
	}
	if tunMode(o.tunAlg) == 0 {
		return errors.New("-tun-auth-alg must be gmac, gcm, poly1305 or chacha20poly1305")
	}
	if o.tunAllow != "" {
		for _, token := range strings.Split(o.tunAllow, ",") {
			p, err := netip.ParsePrefix(token)
			if err != nil || !p.Addr().Is4() {
				return fmt.Errorf("-tun-allow-src: invalid IPv4 prefix %q", token)
			}
			s.tunAllow = append(s.tunAllow, p.Masked())
		}
	}
	overhead := 0
	if o.tunUnsafe {
		if o.tunKey != "" || o.tunPrivate != "" || o.tunPeer != "" || o.tunAlg != "gmac" || o.tunWireTrace != "" {
			return errors.New("-tun-unsafe cannot use authentication options")
		}
	} else {
		if o.tunKey == "" || o.tunPrivate == "" || o.tunPeer == "" {
			return errors.New("-tun requires -tun-private-key, -tun-peer-key and -tun-auth-keyfile")
		}
		if o.server && len(s.tunAllow) == 0 {
			return errors.New("authenticated hub requires -tun-allow-src")
		}
		var err error
		if s.tunKeys, err = o.readTunKeys(); err != nil {
			return err
		}
		// The largest control datagram, the (wrapped) initiation, must fit the path too.
		if c := tunInitLen + o.keyOvh() + 28; c > o.tunPathMTU {
			return fmt.Errorf("-tun-path-mtu %d: below the %d-byte handshake initiation (IPv4/UDP included)", o.tunPathMTU, c)
		}
		overhead = tunOverhead
	}
	overhead += o.keyOvh()
	if o.tunPathMTU < 68 || o.tunPathMTU > 65535 || s.size.payload < 68 || s.size.inner+overhead+28 > o.tunPathMTU {
		return fmt.Errorf("-maxpkt %d exceeds TUN path budget (inner IP minimum 68; WAN MTU %d, overhead %d)", s.size.payload, o.tunPathMTU, hdrLen+2+overhead+28)
	}
	// Reserve room for the fixed-size Noise initiation, even with a small inner MTU.
	s.size.buf = max(s.size.inner+overhead+1, tunInitLen+o.keyOvh()+1)
	if o.tunWireTrace == "" && o.tunTraceMax != tunTraceDefaultMax {
		return errors.New("-tun-wire-trace-max requires -tun-wire-trace")
	}
	if o.tunTraceMax < tunTraceMinBudget {
		return fmt.Errorf("-tun-wire-trace-max must be at least %d bytes", tunTraceMinBudget)
	}
	return nil
}

func (o *rawOptions) readTunKeys() (*tunKeys, error) {
	priv, err := readTunKey(o.tunPrivate)
	if err != nil {
		return nil, err
	}
	private, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	peer, err := readTunKey(o.tunPeer)
	if err != nil {
		return nil, err
	}
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	if _, err = private.ECDH(public); err != nil {
		return nil, fmt.Errorf("invalid TUN peer key: %w", err)
	}
	psk, err := readTunKey(o.tunKey)
	if err != nil {
		return nil, err
	}
	own := private.PublicKey().Bytes()
	if string(own) == string(peer) {
		return nil, errors.New("TUN local and peer static keys must differ")
	}
	return &tunKeys{mode: tunMode(o.tunAlg), own: noise.DHKey{Private: priv, Public: own}, peer: peer, psk: psk}, nil
}

// obfsKey is the obfuscation key: -kfile's content, else -k; "-" derives it from t's preshared
// key (issue #52).
func (o *rawOptions) obfsKey(t *tunKeys) (string, error) {
	key := o.key
	if o.keyFile != "" {
		b, err := os.ReadFile(o.keyFile)
		if err != nil {
			return "", err
		}
		if key = strings.TrimSpace(string(b)); key == "" {
			return "", fmt.Errorf("-kfile %s: empty", o.keyFile)
		}
	}
	if key == "-" {
		if t == nil {
			return "", errors.New("-k -: derives the key from the TUN preshared key; needs -tun with -tun-auth-keyfile")
		}
		key = pskObfsKey(t.psk)
	}
	return key, nil
}

// paceConfig is the pacer's configuration (nil: off) for packet buffers of buf bytes.
func (o *rawOptions) paceConfig(buf int) (*pace.Config, error) {
	if o.pace == "" {
		if o.paceObs {
			return nil, errors.New("-pace-obs needs -pace")
		}
		return nil, nil
	}
	bps, err := parseRate(o.pace)
	if err != nil || bps < 1e6 {
		return nil, fmt.Errorf("-pace %s: want a rate of at least 1M bit/s (%v)", o.pace, err)
	}
	if o.paceDelay <= 0 {
		return nil, fmt.Errorf("-pace-delay %v: want a positive duration", o.paceDelay)
	}
	if least := buf + obfsOvh + pace.IPUDP; o.paceBurst < least || o.paceMax < o.paceBurst {
		return nil, fmt.Errorf("-pace-burst %d, -pace-max %d: want %d <= burst <= max", o.paceBurst, o.paceMax, least)
	}
	c := pace.Config{Rate: bps / 8, Burst: float64(o.paceBurst), MaxAge: int64(o.paceDelay), MaxBytes: o.paceMax}
	if err := c.Check(); err != nil {
		return nil, fmt.Errorf("-pace: %v", err)
	}
	return &c, nil
}

// parseStages reads -pipeline or -pipeline-tx: the direction's stages, 1 for off.
func parseStages(name, v string) (int, error) {
	switch v {
	case "off", "1", "":
		return 1, nil
	case "2":
		return 2, nil
	case "3":
		return 3, nil
	}
	return 0, fmt.Errorf("%s %q: want off, 2 or 3", name, v)
}

// parseFEC reads -f: k:m (fixed, min = max = m) or k:min:max.
func parseFEC(f string) (k, mmin, mmax int, err error) {
	p := strings.Split(f, ":")
	if len(p) < 2 || len(p) > 3 {
		return 0, 0, 0, fmt.Errorf("-f %q: want k:m or k:min:max", f)
	}
	v := make([]int, len(p))
	for i, x := range p {
		if v[i], err = strconv.Atoi(x); err != nil {
			return 0, 0, 0, fmt.Errorf("-f %q: %v", f, err)
		}
	}
	k, mmin, mmax = v[0], v[1], v[len(v)-1]
	// k = 1 (every packet its own block, parity = copies) has no real use; refused since adaptive FEC.
	if k < 2 || mmin < 0 || mmin > mmax || k+mmax > maxShards {
		return 0, 0, 0, fmt.Errorf("-f %q: want k >= 2, 0 <= min <= max, k+max <= %d", f, maxShards)
	}
	return
}

// endpoint is a UDP address option, host:port.
type endpoint struct {
	text string
	addr *net.UDPAddr // nil: has a host or service name to look up
	// addr as far as it is known without a lookup. A name in it counts as 127.0.0.1, or as
	// port 1, which every check accepts: start checks the real address.
	known *net.UDPAddr
}

// parseEndpoint checks an address as far as that takes no lookup: names are resolved at start.
func parseEndpoint(v string) (endpoint, error) {
	e := endpoint{text: v}
	host, port, err := net.SplitHostPort(v)
	if v != "" && err != nil {
		return e, err
	}
	_, ipErr := netip.ParseAddr(host)
	name, service := host != "" && ipErr != nil, !numericPort(port)
	if !name && !service {
		e.addr, err = net.ResolveUDPAddr("udp4", v)
		e.known = e.addr
		return e, err
	}
	if name {
		host = "127.0.0.1"
	}
	if service {
		port = "1"
	}
	e.known, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(host, port))
	return e, err
}

// numericPort reports whether a port is a number to the net package, which looks up any other.
func numericPort(p string) bool {
	if p != "" && (p[0] == '+' || p[0] == '-') {
		p = p[1:]
	}
	return strings.Trim(p, "0123456789") == ""
}

// resolve is the endpoint's address, looked up if it has names.
func (e endpoint) resolve() (*net.UDPAddr, error) {
	if e.addr != nil {
		return e.addr, nil
	}
	return net.ResolveUDPAddr("udp4", e.text)
}

// checkTunEnds checks TUN mode's UDP addresses.
func (s *settings) checkTunEnds(listen, remote *net.UDPAddr) error {
	if s.tun == "" {
		return nil
	}
	auth := s.tunKeys != nil
	if listen.Port == 0 && (!auth || s.server) || (!auth || s.client) && (remote.Port == 0 || remote.IP == nil || remote.IP.IsUnspecified()) {
		return errors.New("-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port")
	}
	return nil
}
