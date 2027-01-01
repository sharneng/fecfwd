package main

// The keys of the config file, and how a command's values become settings (config.go).

import (
	"crypto/ecdh"
	"encoding/base64"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/flynn/noise"

	"github.com/sharneng/fecfwd/internal/pace"
)

// key is a key of the config file.
type key struct {
	name, help, def string   // def: the default, for the help
	secret          bool     // never shown, and on the command line only as file:PATH
	words           []string // values of a secret key that aren't secrets
}

var configKeys = []key{
	{name: "fec", help: "parity this end sends: K:M, or K:MIN:MAX to adapt it to the measured loss", def: "20:10"},
	{name: "target", help: "with K:MIN:MAX, % of data lost after repair: N! at most, N on average", def: "0.1!"},
	{name: "private-key", help: "this end's X25519 private key, base64 or file:PATH; tun: only", def: "none, required with tun:", secret: true},
	{name: "peer-key", help: "the other end's public key, base64 or file:PATH", def: "none, required with tun:"},
	{name: "psk", help: "secret shared by both ends, base64 or file:PATH; or derived, from the other two keys", def: "none, required with tun:", secret: true, words: []string{"derived"}},
	{name: "cipher", help: "gmac or poly1305 (authenticated), gcm or chacha20poly1305 (also encrypted); the same at both ends", def: "gmac"},
	{name: "tun-allow", help: "source prefixes allowed inside the tunnel, separated by commas", def: "all on a client; required on a server"},
	{name: "mtu", help: "the WAN path's MTU, the same at both ends", def: "1500 with tun:; with udp: not set, payloads up to 1500 bytes"},
	{name: "obfs", help: "hide the packet format: off, a key or file:PATH; the same at both ends", def: "derived from psk; off without keys", secret: true, words: []string{"off"}},
	{name: "gso", help: "TX/RX, most packets per segmentation group (2..64) towards WIRE and LOCAL", def: "1/1, off"},
	{name: "pipeline", help: "TX/RX, stages (1..3) towards WIRE and LOCAL", def: "1/1, off"},
	{name: "log-interval", help: "how often to log a summary, or off", def: "off"},
	{name: "status-file", help: "rewrite this file with the counters every 100 ms, or off", def: "off"},
	{name: "trace", help: "LEG:DIR, write per-packet traces into DIR; the same LEG at both ends, or off", def: "off"},

	{name: "short-target", help: "% of short blocks that may fail, or off; at most or on average, as target", def: "the number in target"},
	{name: "short-min", help: "fewest parity packets for a short block that gets any", def: "2 with K:MIN:MAX, else 0"},
	{name: "block-timeout", help: "send a partly filled block after this long", def: "4ms"},
	{name: "pace", help: "RATE:DELAY[:BURST], pace the packets towards WIRE, e.g. 500M:100ms, or off", def: "off"},
	{name: "trace-buf", help: "memory for trace buffers", def: "2MiB"},
	{name: "trace-min-free", help: "stop tracing below this much free disk space", def: "1GiB"},
	{name: "sockbuf", help: "socket buffers, each way", def: "4MiB"},
	{name: "local-endpoint", help: "UDP client: the only local address to accept packets from and return them to", def: "the last local sender"},
	{name: "max-sessions", help: "UDP server: TOTAL[:PER-IP] sessions", def: "32:8"},
}

func keyNamed(name string) *key {
	for i := range configKeys {
		if configKeys[i].name == name {
			return &configKeys[i]
		}
	}
	return nil
}

// config is a command's validated configuration.
type config struct {
	*settings
	local, wire value            // as given
	wireAddr    string           // WIRE's address, also with file:PATH
	keys        map[string]value // the keys in effect, defaults included
	debug       map[string]value
	warnings    []string
	secretFile  string // the config file, if a secret is in it
	cmd         *command
	file        map[string]value // the config file's keys, also those that the command line overrides
}

// loader validates a command. The first error stays in err, and the ones after it don't count.
type loader struct {
	*config
	prev *config // a reload: the configuration before it
	err  error
}

func (c *command) load() (*config, error) { return c.reload(nil) }

// reload is load for a process that runs with prev already: the address in WIRE's file stays.
func (c *command) reload(prev *config) (*config, error) {
	var file map[string]value
	if c.configFile.text != "" {
		var err error
		if file, err = readConfig(c.configFile); err != nil {
			return nil, err
		}
	}
	return c.with(file, prev)
}

// with validates the command together with the config file's keys.
func (c *command) with(file map[string]value, prev *config) (*config, error) {
	l := &loader{prev: prev, config: &config{settings: &settings{}, local: c.local, wire: c.wire, keys: map[string]value{}, debug: c.debug, cmd: c, file: file}}
	for k, v := range file {
		l.keys[k] = v
		if keyNamed(k).literal(v.text) {
			l.secretFile = c.configFile.text
		}
	}
	for k, v := range c.keys {
		l.keys[k] = v
	}
	for _, step := range []func(){l.ends, l.parity, l.protection, l.sizes, l.directions, l.pacing, l.outputs, l.limits} {
		if step(); l.err != nil {
			return nil, l.err
		}
	}
	return l.config, nil
}

// literal reports whether v, a value of k, is a secret itself.
func (k *key) literal(v string) bool {
	return k.secret && !strings.HasPrefix(v, "file:") && !slices.Contains(k.words, v)
}

func (l *loader) fail(err error) {
	if l.err == nil {
		l.err = err
	}
}

// bad is an error about the value of key, or about its absence.
func (l *loader) bad(key, what string, a ...any) {
	l.fail(l.keys[key].errorf(key, what, a...))
}

// given says whether the file or the command line sets key.
func (l *loader) given(key string) bool { return l.keys[key].from != source{} }

// get is key's value, def if it isn't given.
func (l *loader) get(key, def string) string {
	if !l.given(key) {
		l.keys[key] = value{text: def}
	}
	return l.keys[key].text
}

// missing is the error for a key that must be set.
func (l *loader) missing(key, why string) { l.fail(&inputError{"", key + " is not set: " + why}) }

func (l *loader) warn(key, what string) {
	l.warnings = append(l.warnings, (&inputError{l.keys[key].from.String(), key + ": " + what}).Error())
}

// ends reads LOCAL and WIRE.
func (l *loader) ends() {
	s := l.settings
	s.server, s.client = l.cmd.server, !l.cmd.server
	local := func(what string) { l.fail(l.local.from.errorf("LOCAL: %s", what)) }
	wire := func(what string) { l.fail(l.wire.from.errorf("WIRE: %s", what)) }

	var near endpoint
	if dev, ok := strings.CutPrefix(l.local.text, "tun:"); ok {
		if !deviceName(dev) {
			local("want tun:DEVICE, a name of at most 15 letters, digits, dots, - or _")
			return
		}
		s.tun = dev
	} else if addr, ok := strings.CutPrefix(l.local.text, "udp:"); ok {
		var host bool
		if near, host, ok = hostPort(addr); !ok {
			local("want udp:HOST:PORT, with an IPv4 address or a name and a port number")
			return
		}
		if s.server && (!host || near.known.Port == 0) {
			local("a server sends to this address: want a host and a port")
			return
		}
	} else {
		local("want udp:HOST:PORT or tun:DEVICE")
		return
	}

	l.wireAddr = l.wire.text
	what := "want HOST:PORT, with an IPv4 address or a name and a port number"
	if path, ok := strings.CutPrefix(l.wire.text, "file:"); ok && l.prev != nil {
		l.wireAddr = l.prev.wireAddr
	} else if ok {
		switch {
		case s.server:
			wire("file: is only for a client: a server's address doesn't change")
			return
		case !filepath.IsAbs(path):
			wire("want an absolute path after file:")
			return
		case !printable(path):
			wire("the path has a character that can't be shown")
			return
		}
		b, err := readSmall(path, 1024)
		if err != nil {
			wire(fileProblem(err))
			return
		}
		what = "in its file: want one line HOST:PORT, with an IPv4 address or a name and a port number"
		l.wireAddr = parseWireFile(b)
	}
	far, host, ok := hostPort(l.wireAddr)
	switch {
	case !ok:
		wire(what)
	case s.client && !host:
		wire("a client needs the server's host; for a server, give -s")
	case far.known.Port == 0:
		wire("the port can't be 0")
	}
	if l.err != nil {
		return
	}
	anyPort, _ := parseEndpoint(":0")
	none, _ := parseEndpoint("")
	switch {
	case s.client && s.tun != "":
		s.listen, s.remote = anyPort, far
	case s.client:
		s.listen, s.remote = near, far
	case s.tun != "":
		s.listen, s.remote = far, none
	default:
		s.listen, s.remote = far, near
	}

	if l.given("local-endpoint") {
		v := l.keys["local-endpoint"].text
		e, _, ok := hostPort(v)
		if ok {
			_, ok = localAddrPort(e.known)
		}
		switch {
		case s.server || s.tun != "":
			l.bad("local-endpoint", "only for a UDP client")
		case !ok:
			l.bad("local-endpoint", "want HOST:PORT, a unicast IPv4 address or a name and a port number that isn't 0")
		}
		s.localPeer = e
	}
}

// parseWireFile is the address in a WIRE file's text, "" if it isn't just one line.
func parseWireFile(b []byte) string {
	line, rest, _ := strings.Cut(string(b), "\n")
	if strings.TrimSpace(rest) != "" {
		return ""
	}
	return strings.TrimSpace(line)
}

// hostPort reads HOST:PORT or :PORT as far as that takes no lookup. host: there is one, and it
// isn't 0.0.0.0. Port names aren't accepted, nor hosts that neither an address nor a name can be.
func hostPort(v string) (e endpoint, host, ok bool) {
	i := strings.LastIndexByte(v, ':')
	if i < 0 {
		return e, false, false
	}
	h, p := v[:i], v[i+1:]
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return e, false, false
	}
	if h != "" {
		if ip, err := netip.ParseAddr(h); err == nil {
			if !ip.Is4() {
				return e, false, false
			}
			host = !ip.IsUnspecified()
		} else if !hostName(h) {
			return e, false, false
		} else {
			host = true
		}
	}
	e, err = parseEndpoint(net.JoinHostPort(h, strconv.FormatUint(port, 10)))
	return e, host, err == nil
}

// nameByte: letters, digits, - and _.
func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// hostName reports whether h can be a host's name: labels of up to 63 bytes, the last one not a
// number, which would be a broken address.
func hostName(h string) bool {
	labels := strings.Split(strings.TrimSuffix(h, "."), ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := range len(l) {
			if !nameByte(l[i]) {
				return false
			}
		}
	}
	return len(h) <= 253 && strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func deviceName(d string) bool {
	for i := range len(d) {
		if !nameByte(d[i]) && d[i] != '.' {
			return false
		}
	}
	return d != "" && len(d) <= 15 && d != "." && d != ".."
}

// percent reads a number above 0 and below 100.
func percent(v string) (float64, bool) {
	if v == "" || strings.Trim(v, "0123456789.") != "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil && f > 0 && f < 100
}

// number reads digits, lo..hi.
func number(v string, lo, hi int) (int, bool) {
	n, err := strconv.ParseUint(v, 10, 31)
	return int(n), err == nil && int(n) >= lo && int(n) <= hi
}

// parity reads fec, target, short-target, short-min and block-timeout.
func (l *loader) parity() {
	s := l.settings
	s.fec = l.get("fec", "20:10")
	var err error
	if strings.Trim(s.fec, "0123456789:") != "" {
		l.bad("fec", "want K:M or K:MIN:MAX")
		return
	}
	if s.k, s.min, s.max, err = parseFEC(s.fec); err != nil {
		l.bad("fec", "want K:M or K:MIN:MAX, with K at least 2, MIN at most MAX, and K + MAX at most %d", maxShards)
		return
	}
	s.adaptive = s.min < s.max

	num, most := strings.CutSuffix(l.get("target", "0.1!"), "!")
	var ok bool
	if s.target, ok = percent(num); !ok {
		l.bad("target", "want a percentage above 0 and below 100, with ! for at most, e.g. 1!, or without for the average, e.g. 1")
		return
	}
	short := l.get("short-target", num)
	if short != "off" {
		if strings.HasSuffix(short, "!") {
			l.bad("short-target", "want a number without !: it follows target")
			return
		}
		if s.shortEps, ok = percent(short); !ok {
			l.bad("short-target", "want a percentage above 0 and below 100, or off")
			return
		}
	}
	s.steer = !most
	if !s.adaptive { // both have defaults, so this is no error
		s.steer, s.shortEps = false, 0
		for _, k := range []string{"target", "short-target"} {
			if l.given(k) && l.keys[k].text != "off" {
				l.warn(k, "no effect with fixed parity; it needs fec = K:MIN:MAX")
			}
		}
	}

	def := "0"
	if s.adaptive {
		def = "2"
	}
	if s.minPar, ok = number(l.get("short-min", def), 0, maxShards); !ok {
		l.bad("short-min", "want a number, 0 to %d", maxShards)
	}
	s.timeout = l.duration("block-timeout", "4ms")
}

// duration reads a positive time.
func (l *loader) duration(key, def string) time.Duration {
	d, err := time.ParseDuration(l.get(key, def))
	if err != nil || d <= 0 {
		l.bad(key, "want a time above 0 with its unit, e.g. %s", def)
	}
	return d
}

// looksLikeKey reports whether v has 32 bytes in base64 anywhere, as WireGuard's tools write keys.
// In a value that would be shown, that is a misplaced key.
func looksLikeKey(v string) bool {
	const n = 44 // characters, the last one is =
	for i := n; i <= len(v); i++ {
		if v[i-1] == '=' {
			if _, ok := base64Key(v[i-n : i]); ok {
				return true
			}
		}
	}
	return false
}

func base64Key(v string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(v)
	return b, err == nil && len(b) == 32
}

// secretText is the value of a key that can be file:PATH: the text itself, or the file's bytes.
func (l *loader) secretText(key string) (b []byte, file bool) {
	v := l.keys[key].text
	path, file := strings.CutPrefix(v, "file:")
	if !file {
		return []byte(v), false
	}
	b, err := readSmall(path, 4096)
	if err != nil {
		l.bad(key, "%s", fileProblem(err))
	}
	return b, true
}

// key32 is the value of private-key, peer-key or psk: base64, or a file with that or with the 32
// bytes themselves.
func (l *loader) key32(key string) []byte {
	b, file := l.secretText(key)
	if l.err != nil || file && len(b) == 32 {
		return b
	}
	k, ok := base64Key(strings.TrimSpace(string(b)))
	switch {
	case ok:
	case file:
		l.bad(key, "its file has no key: want 32 bytes, or their 44 characters of base64")
	default:
		l.bad(key, "want 44 characters of base64, as from wg genkey, or file:PATH")
	}
	return k
}

// protection reads the keys, cipher, tun-allow and obfs.
func (l *loader) protection() {
	s := l.settings
	pair := []string{"private-key", "peer-key"}
	switch {
	case s.tun == "":
		for _, k := range append(pair, "cipher", "psk") {
			if l.given(k) {
				l.bad(k, "not supported yet with udp: as LOCAL, only with tun:")
			}
		}
		if l.given("tun-allow") {
			l.bad("tun-allow", "only with tun: as LOCAL")
		}
	case !l.given(pair[0]) && !l.given(pair[1]):
		l.missing(pair[0], "tun: needs private-key, peer-key and psk")
	case !l.given(pair[0]):
		l.missing(pair[0], "peer-key needs it")
	case !l.given(pair[1]):
		l.missing(pair[1], "private-key needs it")
	case !l.given("psk"):
		l.missing("psk", "it is required with private-key and peer-key; give both ends the same, e.g. from wg genpsk")
	default:
		l.tunnel()
	}
	if l.err != nil {
		return
	}

	switch v := l.keys["obfs"].text; {
	case !l.given("obfs") && s.tunKeys == nil, v == "off":
		l.get("obfs", "off")
	case !l.given("obfs"):
		l.get("obfs", "derived")
		s.pskObfs = true
		s.useKeys()
	default:
		b, file := l.secretText("obfs")
		s.key = strings.TrimSpace(string(b))
		if s.key == "" {
			l.bad("obfs", "its file is empty")
		}
		if file {
			return
		}
		switch strings.ToLower(v) { // each would be a key that anyone can guess
		case "-", "derived", "default":
			l.bad("obfs", "not a key; for the key derived from psk, leave obfs out")
		case "off", "on", "none", "no", "yes", "true", "false":
			l.bad("obfs", "not a key; want off, a key or file:PATH")
		}
	}
}

// tunnel reads what only a TUN device and its keys need.
func (l *loader) tunnel() {
	s := l.settings
	mode := tunMode(l.get("cipher", "gmac"))
	if mode == 0 {
		l.bad("cipher", "want gmac, gcm, poly1305 or chacha20poly1305")
	}
	if l.given("tun-allow") {
		for _, p := range strings.Split(l.keys["tun-allow"].text, ",") {
			n, err := netip.ParsePrefix(strings.TrimSpace(p))
			if err != nil || !n.Addr().Is4() {
				l.bad("tun-allow", "want IPv4 prefixes separated by commas, e.g. 10.0.0.2/32")
				return
			}
			s.tunAllow = append(s.tunAllow, n.Masked())
		}
	} else if s.server {
		l.missing("tun-allow", "a server with tun: needs the source addresses it allows, e.g. 10.0.0.2/32")
	}
	priv, peer := l.key32("private-key"), l.key32("peer-key")
	var psk []byte
	derived := l.keys["psk"].text == "derived"
	if !derived {
		psk = l.key32("psk")
	}
	if l.err != nil {
		return
	}
	private, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		l.bad("private-key", "not a valid X25519 key")
		return
	}
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err == nil {
		var shared []byte
		shared, err = private.ECDH(public) // refuses a peer key that gives all zeros
		clear(shared)
	}
	own := private.PublicKey().Bytes()
	switch {
	case err != nil:
		l.bad("peer-key", "not a valid X25519 public key")
	case string(own) == string(peer):
		l.bad("peer-key", "it belongs to private-key: want the other end's public key")
	case string(priv) == string(peer):
		l.bad("peer-key", "it is the same as private-key: want the other end's public key")
	}
	s.tunKeys = &tunKeys{mode: mode, own: noise.DHKey{Private: priv, Public: own}, peer: peer, psk: psk, derived: derived}
	if derived && l.prev != nil && l.prev.tunKeys != nil {
		// A reload keeps the secret from the start. With other keys it is refused anyway.
		if p := l.prev.tunKeys; p.derived && string(p.own.Private) == string(priv) && string(p.peer) == string(peer) {
			s.tunKeys.psk = p.psk
		}
	}
}

// sizes reads mtu, which gives the largest payload.
func (l *loader) sizes() {
	s := l.settings
	obfs := 0
	if l.keys["obfs"].text != "off" {
		obfs = obfsOvh
	}
	over := 28 + hdrLen + 2 + obfs
	if s.tun == "" {
		payload := defaultMaxPayload
		if l.given("mtu") {
			mtu, ok := number(l.keys["mtu"].text, 68, 65535)
			if !ok {
				l.bad("mtu", "want a number, 68 to 65535")
				return
			}
			payload = mtu - over
		} else {
			l.get("mtu", "not set")
		}
		s.size = sizesFor(payload)
		return
	}
	over += tunOverhead
	// Room for a minimal IP packet, and for the largest control datagram.
	least := max(over+68, tunInitLen+obfs+28)
	mtu, ok := number(l.get("mtu", "1500"), least, 65535)
	if !ok {
		l.bad("mtu", "want a number, %d to 65535 with these settings", least)
		return
	}
	s.tunPathMTU = mtu
	s.size = sizesFor(mtu - over)
	s.size.buf = max(s.size.inner+tunOverhead+obfs+1, tunInitLen+obfs+1)
}

// txrx reads TX/RX. A half left out is 1.
func (l *loader) txrx(key string, hi int) (tx, rx int) {
	a, b, ok := strings.Cut(l.get(key, "1/1"), "/")
	one := func(v string) int {
		if v == "" {
			return 1
		}
		n, good := number(v, 1, hi)
		ok = ok && good
		return n
	}
	tx, rx = one(a), one(b)
	if !ok || a == "" && b == "" {
		l.bad(key, "want TX/RX, each 1 to %d or left out, e.g. 2/ or /2", hi)
	}
	return
}

// directions reads gso and pipeline.
func (l *loader) directions() {
	s := l.settings
	s.gsoTx, s.gsoRx = l.txrx("gso", 64)
	if s.gsoRx > 1 && s.tun != "" {
		l.bad("gso", "RX is only for udp: as LOCAL")
	}
	s.pipelineTx, s.pipeline = l.txrx("pipeline", 3)
	if s.pipeline > 1 && s.server && s.tun == "" {
		l.bad("pipeline", "RX above 1 is not supported on a UDP server")
	}
}

// size reads bytes, with KiB, MiB or GiB, lo..hi.
func size(v string, lo, hi int64) (int64, bool) {
	shift := 0
	for i, u := range []string{"KiB", "MiB", "GiB"} {
		if n, ok := strings.CutSuffix(v, u); ok {
			v, shift = n, 10*(i+1)
			break
		}
	}
	n, err := strconv.ParseUint(v, 10, 62)
	if err != nil || n > math.MaxInt64>>shift {
		return 0, false
	}
	b := int64(n) << shift
	return b, b >= lo && b <= hi
}

func (l *loader) size(key, def string, lo, hi int64) int64 {
	n, ok := size(l.get(key, def), lo, hi)
	if !ok {
		l.bad(key, "want a size with KiB, MiB or GiB, or in bytes, from %d to %d bytes", lo, hi)
	}
	return n
}

const (
	maxPaceDelay = 300 * time.Millisecond
	paceBurst    = "16KiB"
)

// pacing reads pace. The queue holds at most what the pacer can send within the delay: a packet
// beyond that would be late anyway.
func (l *loader) pacing() {
	s := l.settings
	_, obs := l.cmd.debug["pace-obs"]
	v := l.get("pace", "off")
	if v == "off" {
		if obs {
			l.fail(l.cmd.debug["pace-obs"].from.errorf("-debug pace-obs needs pace"))
		}
		return
	}
	p := strings.Split(v, ":")
	if len(p) == 2 {
		p = append(p, paceBurst)
	}
	if len(p) != 3 {
		l.bad("pace", "want RATE:DELAY or RATE:DELAY:BURST, e.g. 500M:100ms")
		return
	}
	bps, err := parseRate(p[0])
	if err != nil || bps < 1e6 || bps > 1e12 {
		l.bad("pace", "want a rate of 1M to 1000G bit/s, e.g. 500M")
		return
	}
	delay, err := time.ParseDuration(p[1])
	if err != nil || delay <= 0 || delay > maxPaceDelay {
		l.bad("pace", "want a delay above 0 and at most %v, e.g. 100ms", maxPaceDelay)
		return
	}
	least := int64(s.size.buf + obfsOvh + pace.IPUDP)
	burst, ok := size(p[2], least, 1<<30)
	if !ok {
		l.bad("pace", "want a burst of %d bytes to 1GiB, e.g. 128KiB", least)
		return
	}
	queue := bps/8*delay.Seconds() + float64(burst)
	s.pace = &pace.Config{Rate: bps / 8, Burst: float64(burst), MaxAge: int64(delay), MaxBytes: int(min(queue, math.MaxInt))}
	if s.pace.Check() != nil {
		l.bad("pace", "not a usable combination")
	}
	if s.pipelineTx > 1 {
		l.bad("pace", "not together with pipeline TX above 1")
	}
}

// outputs reads log-interval, status-file, the trace's keys and the debug switches.
func (l *loader) outputs() {
	s := l.settings
	if l.get("log-interval", "off") != "off" {
		if s.stats = l.duration("log-interval", "10m"); l.err != nil {
			return
		}
	}
	if v := l.get("status-file", "off"); v != "off" {
		s.status = v
	}
	s.traceBuf = int(l.size("trace-buf", "2MiB", traceChunk, 1<<30))
	s.traceMinFree = l.size("trace-min-free", "1GiB", 0, 1<<50)
	if v := l.get("trace", "off"); v != "off" {
		leg, dir, ok := strings.Cut(v, ":")
		switch {
		case !ok || leg == "" || dir == "" || strings.Contains(leg, "/"):
			l.bad("trace", "want LEG:DIR, a name that both ends use and a directory, or off")
		case s.pipelineTx > 1:
			l.bad("trace", "not together with pipeline TX above 1")
		}
		s.traceLeg, s.trace = leg, dir
	} else {
		for _, k := range []string{"trace-buf", "trace-min-free"} {
			if l.given(k) {
				l.warn(k, "no effect without trace")
			}
		}
	}

	d := l.cmd.debug
	if v, ok := d["drop"]; ok {
		f, err := strconv.ParseFloat(v.text, 64)
		if s.drop = f; err != nil || !(f >= 0 && f <= 1) {
			l.fail(v.from.errorf("-debug drop: want a share from 0 to 1"))
		}
	}
	_, s.pipeProf = d["pipe-prof"]
	_, s.paceObs = d["pace-obs"]
	if v, ok := d["pprof"]; ok {
		_, _, ok := hostPort(v.text)
		switch {
		case startDebug == nil:
			l.fail(v.from.errorf("-debug pprof: not in this build, it needs -tags pprof"))
		case !ok:
			l.fail(v.from.errorf("-debug pprof: want an address, HOST:PORT"))
		}
		s.pprof = v.text
	}
}

// limits reads sockbuf and max-sessions.
func (l *loader) limits() {
	s := l.settings
	s.sockBuf = int(l.size("sockbuf", "4MiB", 1, 1<<30))
	total, per := 32, 8
	if s.tun != "" || s.client {
		if l.given("max-sessions") {
			l.bad("max-sessions", "only for a UDP server")
		}
	} else {
		a, b, two := strings.Cut(l.get("max-sessions", "32:8"), ":")
		var ok, ok2 bool
		total, ok = number(a, 1, 1024)
		if per, ok2 = min(8, total), true; two {
			per, ok2 = number(b, 1, 1024)
		}
		if !ok || !ok2 {
			l.bad("max-sessions", "want TOTAL or TOTAL:PER-IP, each 1 to 1024")
		}
	}
	s.maxSessions, s.maxSessionsIP = total, per
	s.sessionRate, s.sessionBurst = defaultSessionRate, total
	// Packets held for repair: 1 MiB for each session, and enough for a few busy ones.
	s.serverRXBytes = repairBytes(total)
}

func repairBytes(sessions int) int { return max(sessions, 32) << 20 }
