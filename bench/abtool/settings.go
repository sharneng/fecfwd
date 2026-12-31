package main

// settings prints the settings in effect that matter for a comparison, one key=value per line and in
// the same words for both option forms (issue #94), so that ab.sh can compare A's with B's:
//
//	abtool settings old FLAGS...              the flags of v0.4.1 and before
//	fecfwd -check ... | abtool settings new   the new form, as fecfwd itself reads it
//
// An option it doesn't know is an error: it could make the two sides differ unnoticed.

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

func settings(args []string) {
	var out string
	var err error
	switch {
	case len(args) > 0 && args[0] == "old":
		out, err = oldSettings(args[1:])
	case len(args) == 1 && args[0] == "new":
		var b []byte
		if b, err = io.ReadAll(os.Stdin); err == nil {
			out, err = newSettings(string(b))
		}
	default:
		usage()
	}
	check(err)
	fmt.Print(out)
}

// oldBools are the old options without a value; oldKnown those with one that a script here may set.
var oldBools = map[string]bool{"c": true, "s": true, "steer": true, "wire-gso": true, "gso": true, "report-target": true, "pace-obs": true, "status-optional": true}
var oldKnown = map[string]bool{"l": true, "r": true, "tun": true, "f": true, "target": true, "shorteps": true, "minpar": true, "timeout": true, "maxpkt": true, "k": true, "kfile": true,
	"tun-private-key": true, "tun-peer-key": true, "tun-auth-keyfile": true, "tun-auth-alg": true, "tun-allow-src": true, "tun-path-mtu": true, "gso-limit": true, "pipeline": true, "pipeline-tx": true,
	"pace": true, "pace-delay": true, "pace-burst": true, "stats": true, "status": true, "rcvbuf": true, "report-classes": true, "peer-max": true}

func oldSettings(args []string) (string, error) {
	o := map[string]string{"f": "20:10", "target": "0.1", "shorteps": "0", "timeout": "4ms", "gso-limit": "64", "pipeline": "off", "pipeline-tx": "off", "tun-auth-alg": "gmac", "tun-path-mtu": "1500", "pace": "off", "rcvbuf": "4194304"}
	for i := 0; i < len(args); i++ {
		n, v, given := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		switch {
		case !strings.HasPrefix(args[i], "-"):
			return "", fmt.Errorf("settings: %q isn't an option", args[i])
		case oldBools[n] && !given:
			v = "true"
		case oldKnown[n] && !given && i+1 < len(args):
			i++
			v = args[i]
		case !(oldKnown[n] || oldBools[n]) || !given:
			return "", fmt.Errorf("settings: don't know what -%s changes, or its value is missing", n)
		}
		o[n] = v
	}
	s := map[string]string{"role": "client", "fec": o["f"], "short-min": "0", "block-timeout": o["timeout"], "pace": o["pace"], "sockbuf": o["rcvbuf"], "obfs": "off", "cipher": "none"}
	if o["s"] == "true" {
		s["role"] = "server"
	}
	if adaptive(o["f"]) {
		s["target"], s["short-target"], s["short-min"] = o["target"]+"!", o["shorteps"], "2"
		if o["steer"] == "true" {
			s["target"] = o["target"]
		}
		if o["shorteps"] == "0" {
			s["short-target"] = "off"
		}
	}
	if v := o["minpar"]; v != "" && v != "-1" {
		s["short-min"] = v
	}
	ovh := 0
	if o["k"] != "" || o["kfile"] != "" {
		s["obfs"], ovh = "a key", 18
		if o["k"] == "-" {
			s["obfs"] = "derived"
		}
	}
	s["payload"] = "1500"
	if o["tun"] != "" {
		s["cipher"] = o["tun-auth-alg"]
		mtu, err := strconv.Atoi(o["tun-path-mtu"])
		if err != nil {
			return "", err
		}
		s["payload"] = strconv.Itoa(mtu - 78 - ovh)
	}
	if v := o["maxpkt"]; v != "" {
		s["payload"] = v
	}
	limit := func(on string) string {
		if o[on] == "true" {
			return o["gso-limit"]
		}
		return "1"
	}
	stages := func(n string) string {
		if o[n] == "off" {
			return "1"
		}
		return o[n]
	}
	s["gso"] = limit("wire-gso") + "/" + limit("gso")
	s["pipeline"] = stages("pipeline-tx") + "/" + stages("pipeline")
	return format(s), nil
}

var payloadRE = regexp.MustCompile(`(?m)^largest (?:MTU for \S+|UDP payload from the local program): (\d+)`)

func newSettings(checked string) (string, error) {
	v := map[string]string{}
	for l := range strings.Lines(checked) {
		if k, rest, ok := strings.Cut(l, "="); ok {
			rest, _, _ = strings.Cut(strings.TrimSpace(rest), "  (")
			v[strings.TrimSpace(k)] = rest
		}
	}
	role, _, _ := strings.Cut(strings.TrimPrefix(checked, "role: "), "\n")
	m := payloadRE.FindStringSubmatch(checked)
	if m == nil || !strings.HasPrefix(checked, "role: ") {
		return "", fmt.Errorf("settings: this isn't the output of fecfwd -check")
	}
	s := map[string]string{"role": role, "payload": m[1]}
	for _, k := range []string{"fec", "short-min", "block-timeout", "pace", "sockbuf", "obfs", "cipher", "gso", "pipeline"} {
		if v[k] == "" {
			return "", fmt.Errorf("settings: -check doesn't show %s", k)
		}
		s[k] = v[k]
	}
	if adaptive(v["fec"]) {
		s["target"], s["short-target"] = v["target"], v["short-target"]
	}
	if s["obfs"] == "set" {
		s["obfs"] = "a key"
	}
	if s["cipher"] == "not set" {
		s["cipher"] = "none"
		if v["private-key"] == "set" {
			s["cipher"] = "gmac"
		}
	}
	if n, ok := strings.CutSuffix(s["sockbuf"], "MiB"); ok {
		mib, err := strconv.Atoi(n)
		if err != nil {
			return "", err
		}
		s["sockbuf"] = strconv.Itoa(mib << 20)
	}
	for _, k := range []string{"gso", "pipeline"} {
		tx, rx, _ := strings.Cut(s[k], "/")
		s[k] = orOne(tx) + "/" + orOne(rx)
	}
	return format(s), nil
}

func orOne(s string) string {
	if s == "" {
		return "1"
	}
	return s
}

// adaptive: K:MIN:MAX with MIN < MAX. With fixed parity the targets have no effect.
func adaptive(fec string) bool {
	f := strings.Split(fec, ":")
	return len(f) == 3 && f[1] != f[2]
}

func format(s map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(s) {
		fmt.Fprintf(&b, "%s=%s\n", k, s[k])
	}
	return b.String()
}
