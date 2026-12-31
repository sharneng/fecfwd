package main

// -check: the settings in effect and where each comes from, and what can be seen of the machine
// without starting anything.

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
)

// shown is a key's value for -check and the log: a secret only as set or derived. peer-key isn't
// a secret, but nothing tells it from one that was put there by mistake.
func (c *config) shown(name string) string {
	v, ok := c.keys[name]
	k := keyNamed(name)
	switch {
	case !ok && name == "tun-allow" && c.tun != "":
		return "all"
	case !ok:
		return "not set"
	case name == "obfs" && v.from == source{}:
		return v.text // off or derived
	case (k.secret || name == "peer-key") && !slices.Contains(k.words, v.text):
		return "set"
	case !c.adaptive && (name == "target" || name == "short-target"):
		return v.text + " (no effect: fec is fixed)"
	}
	return v.text
}

// print writes the settings, one per line.
func (c *config) print(w io.Writer) {
	line := func(name, v string, from source) { fmt.Fprintf(w, "%-15s = %s  (%v)\n", name, v, from) }
	role := "client"
	if c.server {
		role = "server"
	}
	fmt.Fprintf(w, "role: %s\n", role)
	line("LOCAL", c.local.text, c.local.from)
	line("WIRE", c.wire.text, c.wire.from)
	if c.wireAddr != c.wire.text {
		fmt.Fprintf(w, "address in WIRE's file: %s\n", c.wireAddr)
	}
	for i := range configKeys {
		name := configKeys[i].name
		line(name, c.shown(name), c.keys[name].from)
	}
	for _, d := range debugHelp {
		if v, ok := c.debug[d.name]; ok {
			if v.text == "" {
				v.text = "on"
			}
			line("-debug "+d.name, v.text, v.from)
		}
	}
	if c.tun != "" {
		fmt.Fprintf(w, "largest MTU for %s: %d\n", c.tun, c.size.payload)
	} else {
		fmt.Fprintf(w, "largest UDP payload from the local program: %d bytes", c.size.payload)
		if mtu := c.size.payload - 32; mtu >= 68 { // the least IPv4 allows
			fmt.Fprintf(w, "; if it is WireGuard, its MTU can be at most %d", mtu)
		}
		fmt.Fprintln(w)
	}
	if c.pace != nil {
		fmt.Fprintf(w, "pace queue: %d bytes\n", c.pace.MaxBytes)
	}
}

// secretWarnings is about a config file with a secret that everyone can read.
func (c *config) secretWarnings() []string {
	if c.secretFile != "" {
		if st, err := os.Stat(c.secretFile); err == nil && st.Mode().Perm()&0o004 != 0 {
			return []string{c.secretFile + ": it has a secret and everyone can read it; use chmod o-r"}
		}
	}
	return nil
}

// machine compares the settings with this machine: an error if fecfwd wouldn't start, and
// warnings.
func (c *config) machine() (warnings []string, err error) {
	warnings = c.secretWarnings()
	if c.status != "" {
		// As the status file is written: a new file, renamed.
		f, err := os.CreateTemp(filepath.Dir(c.status), ".fecfwd-check-*")
		if err == nil {
			f.Close()
			err = os.Remove(f.Name())
		}
		if err != nil {
			warnings = append(warnings, c.keys["status-file"].errorf("status-file", "can't write to its directory as this user").Error())
		}
	}
	if c.tun != "" {
		if dev, e := net.InterfaceByName(c.tun); e != nil {
			warnings = append(warnings, "LOCAL: the device doesn't exist here (yet), so its MTU isn't checked")
		} else if err = c.deviceMTU(dev.MTU); err == nil && dev.Flags&net.FlagUp == 0 {
			warnings = append(warnings, "LOCAL: the device isn't up")
		}
	}
	return warnings, err
}

// deviceMTU checks the TUN device's MTU: a larger packet would not fit the WAN's.
func (c *config) deviceMTU(mtu int) error {
	if mtu > c.size.payload {
		return c.local.from.errorf("LOCAL: the device's MTU is %d, it can be at most %d with these settings", mtu, c.size.payload)
	}
	return nil
}

// runCheck is -check: it prints the settings and warnings to out, and returns why fecfwd wouldn't
// start.
func (c *command) runCheck(out io.Writer) error {
	cfg, err := c.load()
	if err != nil {
		return err
	}
	cfg.print(out)
	warnings, err := cfg.machine()
	for _, w := range append(cfg.warnings, warnings...) {
		fmt.Fprintf(out, "warning: %s\n", w)
	}
	return err
}
