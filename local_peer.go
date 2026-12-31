package main

import (
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
)

// localAddrPort accepts a usable unicast IPv4 UDP endpoint, normalizing mapped
// IPv4 addresses so matching does not depend on the socket representation.
func localAddrPort(a *net.UDPAddr) (netip.AddrPort, bool) {
	if a == nil || a.Port <= 0 || a.Port > 65535 {
		return netip.AddrPort{}, false
	}
	ap := unmapped(a)
	ip := ap.Addr()
	if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.As4() == [4]byte{255, 255, 255, 255} {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// parseLocalPeer checks -local-peer as far as that takes no lookup (see parseEndpoint).
func parseLocalPeer(value string, client, tun bool) (endpoint, error) {
	if value == "" {
		return endpoint{}, nil
	}
	if !client || tun {
		return endpoint{}, fmt.Errorf("-local-peer requires UDP client mode (-c without -tun)")
	}
	e, err := parseEndpoint(value)
	if err != nil {
		return e, fmt.Errorf("-local-peer %q: %w", value, err)
	}
	_, err = checkLocalPeer(value, e.known)
	return e, err
}

// resolveLocalPeer is -local-peer's address, nil if it isn't set.
func resolveLocalPeer(e endpoint) (*net.UDPAddr, error) {
	if e.text == "" {
		return nil, nil
	}
	a, err := e.resolve()
	if err != nil {
		return nil, fmt.Errorf("-local-peer %q: %w", e.text, err)
	}
	return checkLocalPeer(e.text, a)
}

func checkLocalPeer(value string, a *net.UDPAddr) (*net.UDPAddr, error) {
	ap, ok := localAddrPort(a)
	if !ok {
		return nil, fmt.Errorf("-local-peer %q: want a unicast IPv4 address and nonzero UDP port", value)
	}
	return net.UDPAddrFromAddrPort(ap), nil
}

// localPeer is the client's return destination. Fixed mode publishes the
// configured address before forwarding starts. Legacy mode publishes the
// last accepted sender; each published address is immutable and safe for the
// inline and pipelined receive paths to snapshot.
type localPeer struct {
	fixed netip.AddrPort
	addr  atomic.Pointer[net.UDPAddr]
}

func newLocalPeer(configured *net.UDPAddr) *localPeer {
	p := &localPeer{}
	if configured != nil {
		p.fixed = unmapped(configured)
		p.addr.Store(net.UDPAddrFromAddrPort(p.fixed))
	}
	return p
}

// accept is called only after local payload validation. In fixed mode the
// source must match the configured endpoint, and the return address is never
// changed by a received datagram.
func (p *localPeer) accept(a net.Addr) bool {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return false
	}
	ap, ok := localAddrPort(ua)
	if !ok {
		return false
	}
	if p.fixed.IsValid() {
		return ap == p.fixed
	}
	if cur := p.addr.Load(); cur == nil || unmapped(cur) != ap {
		p.addr.Store(net.UDPAddrFromAddrPort(ap))
	}
	return true
}
