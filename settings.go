package main

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/flynn/noise"

	"github.com/sharneng/fecfwd/internal/pace"
)

// settings is what the process runs with. config.load makes it, from the command line and the
// config file, and nothing modifies it afterwards.
type settings struct {
	client, server bool
	tun            string // LOCAL's TUN device, "" for UDP mode
	listen, remote endpoint
	localPeer      endpoint // local-endpoint; unset: learn it

	liveSettings
	k int // of fec

	size       sizes // from mtu, obfs and the TUN overhead
	pipeline   int   // stages of the decode direction, 1: off
	pipelineTx int   // stages of the encode direction, 1: off
	gsoTx      int   // most packets per GSO group to the wire, 1: off; gsoOn: the kernel can
	gsoRx      int   // the same to local WireGuard
	sockBuf    int

	key        string   // the obfuscation key itself; "": off
	pskObfs    bool     // key comes from psk
	tunKeys    *tunKeys // nil: UDP mode
	tunPathMTU int

	status          string // status-file, "": off
	trace, traceLeg string // the directory, "": off
	traceBuf        int
	traceMinFree    int64

	// -debug
	drop              float64
	pipeProf, paceObs bool
	pprof             string
}

// liveSettings are those that a reload can change (reload.go). Read them from live(), not from conf.
type liveSettings struct {
	fec      string        // as given, for the trace header (parsed: k, min, max)
	min, max int           // fixed parity: min = max
	adaptive bool          // min < max
	target   float64       // %
	steer    bool          // target is the average to reach, not the most to allow
	shortEps float64       // short-target, %; 0: off
	minPar   int           // short-min
	timeout  time.Duration // block-timeout
	pace     *pace.Config  // nil: off
	tunAllow []netip.Prefix
	stats    time.Duration // log-interval, 0: off

	maxSessions, maxSessionsIP int
	sessionRate, sessionBurst  int
	serverRXBytes              int
}

// tunKeys authenticate a TUN link.
type tunKeys struct {
	mode    byte
	own     noise.DHKey
	peer    []byte
	psk     []byte // nil with derived, until start
	derived bool   // psk = derived
}

// conf is the settings the process started with: set once by start, before anything reads it. For
// those that a reload can change, see live.
var conf *settings

// startDebug is set by pprof.go in builds with -tags pprof.
var startDebug func(addr string)

var errFEC = errors.New("not a usable k:m or k:min:max")

// parseFEC reads fec: k:m (fixed, min = max = m) or k:min:max.
func parseFEC(f string) (k, mmin, mmax int, err error) {
	p := strings.Split(f, ":")
	if len(p) < 2 || len(p) > 3 {
		return 0, 0, 0, errFEC
	}
	v := make([]int, len(p))
	for i, x := range p {
		if v[i], err = strconv.Atoi(x); err != nil {
			return 0, 0, 0, errFEC
		}
	}
	k, mmin, mmax = v[0], v[1], v[len(v)-1]
	// k = 1 (every packet its own block, parity = copies) has no real use; refused since adaptive FEC.
	if k < 2 || mmin < 0 || mmin > mmax || k+mmax > maxShards {
		return 0, 0, 0, errFEC
	}
	return
}

// endpoint is a UDP address as given, host:port.
type endpoint struct {
	text string
	addr *net.UDPAddr // nil: has a host name to look up
	// addr as far as it is known without a lookup. A name in it counts as 127.0.0.1,
	// which every check accepts: start checks the real address.
	known *net.UDPAddr
}

// parseEndpoint checks an address with a numeric port, as far as that takes no lookup: names are
// resolved at start.
func parseEndpoint(v string) (endpoint, error) {
	e := endpoint{text: v}
	host, port, err := net.SplitHostPort(v)
	if v != "" && err != nil {
		return e, err
	}
	_, ipErr := netip.ParseAddr(host)
	if name := host != "" && ipErr != nil; name {
		e.known, err = net.ResolveUDPAddr("udp4", net.JoinHostPort("127.0.0.1", port))
		return e, err
	}
	e.addr, err = net.ResolveUDPAddr("udp4", v)
	e.known = e.addr
	return e, err
}

// resolve is the endpoint's address, looked up if it has names. what is the setting it comes
// from: an error names only that, not the host.
func (e endpoint) resolve(what string) (*net.UDPAddr, error) {
	if e.addr != nil {
		return e.addr, nil
	}
	a, err := net.ResolveUDPAddr("udp4", e.text)
	if err == nil {
		return a, nil
	}
	problem := "looking up its host failed"
	var d *net.DNSError
	var ae *net.AddrError
	switch {
	case errors.As(err, &d) && d.IsNotFound:
		problem = "its host wasn't found"
	case errors.As(err, &d) && d.IsTimeout:
		problem = "looking up its host timed out"
	case errors.As(err, &ae):
		problem = "its host has no IPv4 address"
	}
	return nil, &inputError{what, problem}
}
