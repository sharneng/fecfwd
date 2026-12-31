package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// configDir has the keys of tunTestKeys, also in base64 (NAME.b64), and other files for the tests.
func configDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tunTestKeys(t, dir)
	for _, n := range []string{"c.private", "c.public", "s.private", "s.public", "psk"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		write(n+".b64", base64.StdEncoding.EncodeToString(b)+"\n")
	}
	write("short", "x")
	write("zero", strings.Repeat("\x00", 32))
	write("blank", " \n")
	write("obfs", " a key \n")
	write("wire", "hub.invalid:5\n")
	write("wire2", "hub.invalid:5\nhub.invalid:6\n")
	write("big", strings.Repeat("x", 5000))
	return dir
}

// loadLine loads a command line, split at spaces, with file as the config file's text. @ is dir.
func loadLine(dir, line, file string) (*config, error) {
	at := func(s string) string { return strings.ReplaceAll(s, "@", dir) }
	c, err := parseCommand(strings.Fields(at(line)))
	if err != nil {
		return nil, err
	}
	keys, err := parseConfig("test.conf", []byte(at(file)))
	if err != nil {
		return nil, err
	}
	return c.with(keys)
}

const (
	udpClient = "udp:127.0.0.1:5400 hub.invalid:51831"
	udpServer = "-s udp:127.0.0.1:51820 :51831"
	tunClient = "-o private-key=file:@/c.private -o peer-key=file:@/s.public -o psk=file:@/psk tun:t0 hub.invalid:51840"
	tunServer = "-s -o private-key=file:@/s.private -o peer-key=file:@/c.public -o psk=file:@/psk -o tun-allow=10.0.0.0/8 tun:t0 :51840"
	adaptive  = "-f 20:0:25 "
)

func TestConfigEnds(t *testing.T) {
	dir := configDir(t)
	for _, c := range []struct{ args, listen, remote, tun string }{
		{udpClient, "127.0.0.1:5400", "hub.invalid:51831", ""},
		{udpServer, ":51831", "127.0.0.1:51820", ""},
		{tunClient, ":0", "hub.invalid:51840", "t0"},
		{tunServer, ":51840", "", "t0"},
		{"udp::5400 1.2.3.4:5", ":5400", "1.2.3.4:5", ""},
		{"udp:localhost:5400 1.2.3.4:5", "localhost:5400", "1.2.3.4:5", ""},
		{"-s udp:wg:5 0.0.0.0:6", "0.0.0.0:6", "wg:5", ""},
		{"-s udp:wg:5 10.0.0.1:6", "10.0.0.1:6", "wg:5", ""},
		{"udp::5400 file:@/wire", ":5400", "hub.invalid:5", ""},
		// Options before, between and after the arguments.
		{"udp:wg:5 -s :6", ":6", "wg:5", ""},
		{"udp:wg:5 :6 -s", ":6", "wg:5", ""},
		{"udp:wg:5 -o fec=3:1 -s -- :6", ":6", "wg:5", ""},
		{"--s --f=3:1 udp:wg:5 :6", ":6", "wg:5", ""},
	} {
		s, err := loadLine(dir, c.args, "")
		if err != nil {
			t.Errorf("%s: %v", c.args, err)
			continue
		}
		server := strings.Contains(" "+c.args, " -s") || strings.Contains(c.args, "--s")
		if s.listen.text != c.listen || s.remote.text != c.remote || s.tun != c.tun || s.server != server || s.client == server {
			t.Errorf("%s: listen %q remote %q tun %q server %v", c.args, s.listen.text, s.remote.text, s.tun, s.server)
		}
		if err := s.checkTunEnds(s.listen.known, s.remote.known); err != nil {
			t.Errorf("%s: %v", c.args, err)
		}
	}
	for _, c := range []struct{ args, want string }{
		{"", "want two arguments, LOCAL and WIRE, not 0\n" + usageLine},
		{"udp::1", "want two arguments, LOCAL and WIRE, not 1\n" + usageLine},
		{"udp::1 a:2 -s b:3", "argument 4: only two arguments are expected, LOCAL and WIRE"},
		{"udp::1 -- -s a:2", "argument 4: only two arguments are expected, LOCAL and WIRE"},
		{"127.0.0.1:1 a:2", "argument 1: LOCAL: want udp:HOST:PORT or tun:DEVICE"},
		{"udp:127.0.0.1 a:2", "argument 1: LOCAL: want udp:HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp:[::1]:5 a:2", "argument 1: LOCAL: want udp:HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp:1.2.3:5 a:2", "argument 1: LOCAL: want udp:HOST:PORT, with an IPv4 address or a name and a port number"},
		{"-s udp::5 :2", "argument 2: LOCAL: a server sends to this address: want a host and a port"},
		{"-s udp:0.0.0.0:5 :2", "argument 2: LOCAL: a server sends to this address: want a host and a port"},
		{"-s udp:wg:0 :2", "argument 2: LOCAL: a server sends to this address: want a host and a port"},
		{"tun: a:2", "argument 1: LOCAL: want tun:DEVICE, a name of at most 15 letters, digits, dots, - or _"},
		{"tun:a/b a:2", "argument 1: LOCAL: want tun:DEVICE, a name of at most 15 letters, digits, dots, - or _"},
		{"tun:abcdefghijklmnop a:2", "argument 1: LOCAL: want tun:DEVICE, a name of at most 15 letters, digits, dots, - or _"},
		{"udp::1 :2", "argument 2: WIRE: a client needs the server's host; for a server, give -s"},
		{"udp::1 0.0.0.0:2", "argument 2: WIRE: a client needs the server's host; for a server, give -s"},
		{"udp::1 a:0", "argument 2: WIRE: the port can't be 0"},
		{"-s udp:wg:1 :0", "argument 3: WIRE: the port can't be 0"},
		{"udp::1 a:domain", "argument 2: WIRE: want HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 a:65536", "argument 2: WIRE: want HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 a:-1", "argument 2: WIRE: want HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 a", "argument 2: WIRE: want HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 a..b:1", "argument 2: WIRE: want HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 file:wire", "argument 2: WIRE: want an absolute path after file:"},
		{"udp::1 file:@/none", "argument 2: WIRE: file not found"},
		{"udp::1 file:@", "argument 2: WIRE: the file can't be read"},
		{"udp::1 file:@/big", "argument 2: WIRE: the file is too large"},
		{"udp::1 file:@/wire2", "argument 2: WIRE: in its file: want one line HOST:PORT, with an IPv4 address or a name and a port number"},
		{"udp::1 file:@/blank", "argument 2: WIRE: in its file: want one line HOST:PORT, with an IPv4 address or a name and a port number"},
		{"-s udp:wg:1 file:@/wire", "argument 3: WIRE: file: is only for a client: a server's address doesn't change"},
		{"-x udp::1 a:2", "argument 1: unknown option"},
		{"-target-x udp::1 a:2", "argument 1: unknown option"},
		{"-cipher gcm udp::1 a:2", "argument 1: -cipher is not an option: use -o cipher=VALUE"},
		{"-s=1 udp::1 a:2", "argument 1: -s takes no value"},
		{"udp::1 a:2 -f", "argument 3: -f: the value is missing"},
		{"udp::1 a:2 -f=", "argument 3: -f: the value is empty"},
		{"udp::1 a:2 -o fec", "argument 4: -o: want KEY=VALUE"},
		{"udp::1 a:2 -o fec=", "argument 4: fec: the value is empty"},
		{"udp::1 a:2 -o x=1", "argument 4: unknown key"},
		{"udp::1 a:2 -o wire=1", "argument 4: not a key: WIRE is the second argument of the command line"},
		{"udp::1 a:2 -o maxpkt=1", "argument 4: maxpkt is not a key: " + oldOptions["maxpkt"].now},
		{"udp::1 a:2 -config x -config y", "argument 6: -config is given twice"},
		{"udp::1 a:2 -config @/none", "argument 4: -config: file not found"},
		{"udp::1 a:2 -debug x", "argument 4: -debug: unknown switch"},
		{"udp::1 a:2 -debug pipe-prof,drop", "argument 4: -debug drop: want drop=SHARE"},
		{"udp::1 a:2 -debug pipe-prof=1", "argument 4: -debug pipe-prof takes no value"},
		{"udp::1 a:2 -debug drop=2", "argument 4: -debug drop: want a share from 0 to 1"},
		{"udp::1 a:2 -debug drop=NaN", "argument 4: -debug drop: want a share from 0 to 1"},
		{"udp::1 a:2 -debug pace-obs", "argument 4: -debug pace-obs needs pace"},
	} {
		at := strings.ReplaceAll(c.args, "@", dir)
		cmd, err := parseCommand(strings.Fields(at))
		if err == nil {
			_, err = cmd.load()
		}
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v; want %s", c.args, err, c.want)
		}
	}
	if _, err := parseCommand([]string{"-h"}); err != errHelp {
		t.Errorf("-h: %v", err)
	}
	if h := help(); !strings.Contains(h, "tun-allow") || !strings.Contains(h, "pace-obs") {
		t.Errorf("help: %s", h)
	}
}

func near(a, b float64) bool { return a-b < 1e-9 && b-a < 1e-9 }

// Every key: its default, values it takes and values it refuses, from the file and with -o.
func TestConfigKeys(t *testing.T) {
	dir := configDir(t)
	b64 := func(n string) string {
		b, err := os.ReadFile(filepath.Join(dir, n+".b64"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	type ok struct {
		args, value string
		check       func(*config) bool
	}
	type bad struct{ args, value, want string }
	for _, k := range []struct {
		name string
		def  func(*config) bool // with udpClient
		ok   []ok
		bad  []bad
	}{
		{"fec", func(s *config) bool {
			return s.k == 20 && s.min == 10 && s.max == 10 && !s.adaptive && s.fec == "20:10"
		},
			[]ok{{udpClient, "20:0:25", func(s *config) bool { return s.k == 20 && s.min == 0 && s.max == 25 && s.adaptive }},
				{udpClient, "2:0", func(s *config) bool { return s.k == 2 && s.max == 0 }}},
			[]bad{{udpClient, "20", "want K:M"}, {udpClient, "1:1", "K at least 2"}, {udpClient, "20:5:4", "MIN at most MAX"}, {udpClient, "200:56", "at most 255"}, {udpClient, "+20:1", "want K:M"}, {udpClient, "off", "want K:M"}}},
		{"target", func(s *config) bool { return near(s.target, 0.1) && !s.steer },
			[]ok{{adaptive + udpClient, "1!", func(s *config) bool { return s.target == 1 && !s.steer && s.shortEps == 1 }},
				{adaptive + udpClient, "2.5", func(s *config) bool { return s.target == 2.5 && s.steer && s.shortEps == 2.5 }},
				{udpClient, "1", func(s *config) bool { return !s.steer && s.shortEps == 0 && len(s.warnings) == 1 }}},
			[]bad{{udpClient, "0", "above 0"}, {udpClient, "100", "below 100"}, {udpClient, "!", "above 0"}, {udpClient, "1!!", "above 0"}, {udpClient, "NaN", "above 0"}, {udpClient, "1e1", "above 0"}, {udpClient, "off", "above 0"}}},
		{"short-target", func(s *config) bool { return s.shortEps == 0 },
			[]ok{{adaptive + udpClient, "2", func(s *config) bool { return s.shortEps == 2 && near(s.target, 0.1) }},
				{adaptive + udpClient, "off", func(s *config) bool { return s.shortEps == 0 && len(s.warnings) == 0 }},
				{udpClient, "off", func(s *config) bool { return s.shortEps == 0 && len(s.warnings) == 0 }},
				{udpClient, "2", func(s *config) bool { return s.shortEps == 0 && len(s.warnings) == 1 }}},
			[]bad{{udpClient, "1!", "without !"}, {udpClient, "0", "above 0"}, {udpClient, "100", "below 100"}}},
		{"short-min", func(s *config) bool { return s.minPar == 0 },
			[]ok{{udpClient, "3", func(s *config) bool { return s.minPar == 3 }}, {adaptive + udpClient, "0", func(s *config) bool { return s.minPar == 0 }},
				{adaptive + udpClient, "2", func(s *config) bool { return s.minPar == 2 }}},
			[]bad{{udpClient, "-1", "0 to 255"}, {udpClient, "256", "0 to 255"}, {udpClient, "x", "0 to 255"}}},
		{"block-timeout", func(s *config) bool { return s.timeout == 4*time.Millisecond },
			[]ok{{udpClient, "8ms", func(s *config) bool { return s.timeout == 8*time.Millisecond }}},
			[]bad{{udpClient, "0s", "above 0"}, {udpClient, "-1ms", "above 0"}, {udpClient, "8", "with its unit"}, {udpClient, "off", "above 0"}}},
		{"private-key", func(s *config) bool { return s.tunKeys == nil },
			[]ok{{tunClient, "file:@/c.private.b64", func(s *config) bool { return bytes.Equal(s.tunKeys.own.Private, bytes.Repeat([]byte{1}, 32)) }}},
			[]bad{{udpClient, "file:@/c.private", "not supported yet with udp:"}, {tunClient, "file:@/none", "file not found"}, {tunClient, "file:@/short", "its file has no key"}, {tunClient, "file:@/big", "too large"}, {tunClient, "file:", "file not found"}}},
		{"peer-key", func(s *config) bool { return s.tunKeys == nil },
			[]ok{{tunClient, b64("s.public"), func(s *config) bool { return len(s.tunKeys.peer) == 32 }}, {tunClient, "file:@/s.public.b64", func(s *config) bool { return len(s.tunKeys.peer) == 32 }}},
			[]bad{{udpClient, "file:@/s.public", "not supported yet with udp:"}, {tunClient, "x", "want 44 characters of base64"}, {tunClient, "file:@/zero", "not a valid X25519 public key"},
				{tunClient, "file:@/c.public", "it belongs to private-key"}, {tunClient, "file:@/c.private", "the same as private-key"}, {tunClient, "file:@", "can't be read"}}},
		{"psk", func(s *config) bool { return s.tunKeys == nil },
			[]ok{{tunClient, "file:@/psk.b64", func(s *config) bool { return bytes.Equal(s.tunKeys.psk, bytes.Repeat([]byte{9}, 32)) }}},
			[]bad{{udpClient, "file:@/psk", "not supported yet with udp:"}, {tunClient, "derived", "derived is not supported yet"}, {tunClient, "file:@/blank", "its file has no key"}}},
		{"cipher", func(s *config) bool { return s.tunKeys == nil },
			[]ok{{tunClient, "gcm", func(s *config) bool { return s.tunKeys.mode == tunGCM }}, {tunClient, "gmac", func(s *config) bool { return s.tunKeys.mode == tunMode("gmac") }},
				{tunClient, "poly1305", func(s *config) bool { return s.tunKeys.mode == tunMode("poly1305") }}, {tunServer, "chacha20poly1305", func(s *config) bool { return s.tunKeys.mode == tunMode("chacha20poly1305") }}},
			[]bad{{udpClient, "gcm", "not supported yet with udp:"}, {tunClient, "aes", "want gmac, gcm"}}},
		{"tun-allow", func(s *config) bool { return s.tunAllow == nil },
			[]ok{{tunClient, "10.0.0.1/8,1.2.3.4/32", func(s *config) bool { return fmt.Sprint(s.tunAllow) == "[10.0.0.0/8 1.2.3.4/32]" }}},
			[]bad{{udpClient, "10.0.0.0/8", "only with tun:"}, {tunClient, "10.0.0.1", "want IPv4 prefixes"}, {tunClient, "::/0", "want IPv4 prefixes"}, {tunClient, "10.0.0.0/8,", "want IPv4 prefixes"}}},
		{"mtu", func(s *config) bool { return s.size == sizesFor(1500) },
			[]ok{{udpClient, "1500", func(s *config) bool { return s.size == sizesFor(1462) }}, {"-o obfs=file:@/obfs " + udpClient, "1500", func(s *config) bool { return s.size == sizesFor(1444) }},
				{udpClient, "65535", func(s *config) bool { return s.size.inner == 65507 }}, {"-o obfs=file:@/obfs " + udpClient, "65535", func(s *config) bool { return s.size.inner+obfsOvh == 65507 }},
				{tunClient, "1492", func(s *config) bool { return s.size.payload == 1492-96 && s.tunPathMTU == 1492 }}, {"-o obfs=off " + tunClient, "1500", func(s *config) bool { return s.size.payload == 1500-78 }}},
			[]bad{{udpClient, "67", "68 to 65535"}, {udpClient, "65536", "68 to 65535"}, {tunClient, "150", "to 65535"}, {tunClient, "x", "to 65535"}}},
		{"obfs", func(s *config) bool { return s.key == "" },
			[]ok{{udpClient, "off", func(s *config) bool { return s.key == "" }}, {udpClient, "file:@/obfs", func(s *config) bool { return s.key == "a key" }},
				{tunClient, "file:@/obfs", func(s *config) bool { return s.key == "a key" }}, {tunClient, "off", func(s *config) bool { return s.key == "" }}},
			[]bad{{udpClient, "file:@/blank", "its file is empty"}, {udpClient, "file:@/none", "file not found"}}},
		{"gso", func(s *config) bool { return s.gsoTx == 1 && s.gsoRx == 1 },
			[]ok{{udpClient, "64/", func(s *config) bool { return s.gsoTx == 64 && s.gsoRx == 1 }}, {udpClient, "/32", func(s *config) bool { return s.gsoTx == 1 && s.gsoRx == 32 }},
				{udpServer, "2/64", func(s *config) bool { return s.gsoTx == 2 && s.gsoRx == 64 }}, {tunServer, "64/", func(s *config) bool { return s.gsoTx == 64 && s.gsoRx == 1 }}, {tunServer, "64/1", func(s *config) bool { return s.gsoTx == 64 && s.gsoRx == 1 }}},
			[]bad{{udpClient, "64", "want TX/RX"}, {udpClient, "65/", "1 to 64"}, {udpClient, "0/", "1 to 64"}, {udpClient, "/", "want TX/RX"}, {udpClient, "1/2/3", "want TX/RX"}, {tunClient, "/64", "only for udp:"}}},
		{"pipeline", func(s *config) bool { return s.pipeline == 1 && s.pipelineTx == 1 },
			[]ok{{udpClient, "/2", func(s *config) bool { return s.pipeline == 2 && s.pipelineTx == 1 }}, {udpClient, "3/", func(s *config) bool { return s.pipeline == 1 && s.pipelineTx == 3 }},
				{tunServer, "2/2", func(s *config) bool { return s.pipeline == 2 && s.pipelineTx == 2 }}, {udpServer, "2/1", func(s *config) bool { return s.pipelineTx == 2 }}},
			[]bad{{udpClient, "2", "want TX/RX"}, {udpClient, "4/", "1 to 3"}, {udpServer, "/2", "not supported on a UDP server"}, {"-o trace=a:b " + udpClient, "2/", "@trace: not together with pipeline"}, {"-o pace=5M:9ms " + udpClient, "2/", "@pace: not together with pipeline"}}},
		{"log-interval", func(s *config) bool { return s.stats == 0 },
			[]ok{{udpClient, "10m", func(s *config) bool { return s.stats == 10*time.Minute }}, {udpClient, "off", func(s *config) bool { return s.stats == 0 }}},
			[]bad{{udpClient, "0s", "above 0"}, {udpClient, "10", "with its unit"}}},
		{"status-file", func(s *config) bool { return s.status == "" },
			[]ok{{udpClient, "/x/y", func(s *config) bool { return s.status == "/x/y" && s.statusOptional }}, {udpClient, "off", func(s *config) bool { return s.status == "" }}},
			[]bad{{udpClient, "a\x01b", "can't be shown"}, {udpClient, "a\xffb", "can't be shown"}, {udpClient, b64("psk"), "looks like a key"}, {udpClient, "/x/" + b64("psk"), "looks like a key"}}},
		{"trace", func(s *config) bool { return s.trace == "" },
			[]ok{{udpClient, "site-a:/x:y", func(s *config) bool { return s.traceLeg == "site-a" && s.trace == "/x:y" }}, {udpClient, "off", func(s *config) bool { return s.trace == "" }}},
			[]bad{{udpClient, "/x", "want LEG:DIR"}, {udpClient, ":/x", "want LEG:DIR"}, {udpClient, "a:", "want LEG:DIR"}, {udpClient, "a/b:/x", "want LEG:DIR"}}},
		{"pace", func(s *config) bool { return s.pace == nil },
			[]ok{{udpClient, "500M:100ms", func(s *config) bool {
				return s.pace.Rate == 500e6/8 && s.pace.Burst == 16<<10 && s.pace.MaxAge == 100e6 && s.pace.MaxBytes == 6250000+16<<10
			}},
				{udpClient, "8M:300ms:128KiB", func(s *config) bool { return s.pace.Burst == 128<<10 && s.pace.MaxBytes == 300000+128<<10 }}, {udpClient, "off", func(s *config) bool { return s.pace == nil }}},
			[]bad{{udpClient, "500M", "want RATE:DELAY"}, {udpClient, "x:1ms", "want a rate"}, {udpClient, "999k:1ms", "want a rate"}, {udpClient, "5M:301ms", "at most 300ms"}, {udpClient, "5M:0s", "want a delay"}, {udpClient, "5M:1ms:1KiB", "want a burst"}, {udpClient, "5M:1ms:16K", "want a burst"}, {udpClient, "5M:1ms:16KiB:1", "want RATE:DELAY"}}},
		{"trace-buf", func(s *config) bool { return s.traceBuf == 2<<20 },
			[]ok{{udpClient, "1MiB", func(s *config) bool { return s.traceBuf == 1<<20 && len(s.warnings) == 1 }}, {"-o trace=a:b " + udpClient, "70000", func(s *config) bool { return s.traceBuf == 70000 && len(s.warnings) == 0 }}},
			[]bad{{udpClient, "1", "want a size"}, {udpClient, "2GiB", "want a size"}}},
		{"trace-min-free", func(s *config) bool { return s.traceMinFree == 1<<30 },
			[]ok{{udpClient, "2GiB", func(s *config) bool { return s.traceMinFree == 2<<30 }}, {udpClient, "0", func(s *config) bool { return s.traceMinFree == 0 }}},
			[]bad{{udpClient, "-1", "want a size"}, {udpClient, "99999999999GiB", "want a size"}}},
		{"sockbuf", func(s *config) bool { return s.rcvBuf == 4<<20 },
			[]ok{{udpClient, "16MiB", func(s *config) bool { return s.rcvBuf == 16<<20 }}, {tunServer, "4096", func(s *config) bool { return s.rcvBuf == 4096 }}},
			[]bad{{udpClient, "0", "want a size"}, {udpClient, "4MB", "want a size"}, {udpClient, "4 MiB", "want a size"}}},
		{"local-endpoint", func(s *config) bool { return s.localPeer.text == "" },
			[]ok{{udpClient, "127.0.0.1:51820", func(s *config) bool { return s.localPeer.known.Port == 51820 }}, {udpClient, "wg:5", func(s *config) bool { return s.localPeer.addr == nil && s.localPeer.text == "wg:5" }}},
			[]bad{{udpServer, "127.0.0.1:5", "only for a UDP client"}, {tunClient, "127.0.0.1:5", "only for a UDP client"}, {udpClient, ":5", "want HOST:PORT"}, {udpClient, "224.0.0.1:5", "want HOST:PORT"}, {udpClient, "1.2.3.4:0", "want HOST:PORT"}, {udpClient, "x", "want HOST:PORT"}}},
		{"max-sessions", func(s *config) bool { return s.maxSessions == 32 && s.maxSessionsIP == 8 },
			[]ok{{udpServer, "64:16", func(s *config) bool {
				return s.maxSessions == 64 && s.maxSessionsIP == 16 && s.sessionBurst == 64 && s.sessionRate == 4 && s.serverRXBytes == 64<<20
			}},
				{udpServer, "4", func(s *config) bool {
					return s.maxSessions == 4 && s.maxSessionsIP == 4 && s.sessionBurst == 4 && s.serverRXBytes == 32<<20
				}}},
			[]bad{{udpServer, "0", "1 to 1024"}, {udpServer, "4:0", "1 to 1024"}, {udpServer, "1025", "1 to 1024"}, {udpServer, "4:4:4", "1 to 1024"}, {udpServer, "off", "1 to 1024"}, {udpClient, "4", "only for a UDP server"}, {tunServer, "4", "only for a UDP server"}}},
	} {
		if s, err := loadLine(dir, udpClient, ""); err != nil || !k.def(s) {
			t.Errorf("%s: default: %v", k.name, err)
		}
		// Without the key's -o in args: tunClient and tunServer set some.
		rest := func(args string) string {
			return regexp.MustCompile(`-o `+k.name+`=\S+ `).ReplaceAllString(args, "")
		}
		for _, c := range k.ok {
			s, err := loadLine(dir, rest(c.args), k.name+" = "+c.value)
			if err != nil || !c.check(s) {
				t.Errorf("%s = %s in the file: %v", k.name, c.value, err)
			}
			s, err = loadLine(dir, rest(c.args)+" -o "+k.name+"="+c.value, "")
			if err != nil || !c.check(s) {
				t.Errorf("-o %s=%s: %v", k.name, c.value, err)
			}
		}
		for _, c := range k.bad {
			name, want := k.name, c.want
			if strings.HasPrefix(want, "@") { // the error is about the other key, from the command line
				if _, err := loadLine(dir, rest(c.args), k.name+" = "+c.value); err == nil || err.Error() != strings.Replace("argument 2: "+want[1:]+" TX above 1", "@", "", 1) {
					t.Errorf("%s = %s: %v", k.name, c.value, err)
				}
				continue
			}
			_, err := loadLine(dir, rest(c.args), "\n"+k.name+" = "+c.value)
			if err == nil || !strings.HasPrefix(err.Error(), "test.conf line 2: "+name+": ") || !strings.Contains(err.Error(), want) {
				t.Errorf("%s = %s in the file: %v; want %s", k.name, c.value, err, want)
			}
			_, err = loadLine(dir, rest(c.args)+" -o "+k.name+"="+strings.ReplaceAll(c.value, " ", ""), "")
			if strings.Contains(c.value, " ") {
				continue
			}
			if err == nil || !strings.HasPrefix(err.Error(), "argument ") || !strings.Contains(err.Error(), ": "+name+": ") || !strings.Contains(err.Error(), want) {
				t.Errorf("-o %s=%s: %v; want %s", k.name, c.value, err, want)
			}
		}
	}

	// The secret keys take the secret itself only in the file.
	for name, v := range map[string]string{"private-key": b64("c.private"), "psk": b64("psk"), "obfs": "some key"} {
		args := regexp.MustCompile(`-o `+name+`=\S+ `).ReplaceAllString(tunClient, "")
		if s, err := loadLine(dir, args, name+" = "+v); err != nil || s.tunKeys == nil {
			t.Errorf("%s in the file: %v", name, err)
		}
		for _, arg := range [][]string{{"-o", name + "=" + v}, {"-o=" + name + "=" + v}} {
			_, err := parseCommand(append(arg, "tun:t0", "a:1"))
			if err == nil || !strings.Contains(err.Error(), name+": a secret on the command line can be seen by everyone") {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	for _, v := range []string{"-", "derived", "On", "OFF", "true"} {
		if _, err := loadLine(dir, udpClient, "obfs = "+v); err == nil || !strings.Contains(err.Error(), "obfs: not a key") {
			t.Errorf("obfs = %s: %v", v, err)
		}
	}
}

// Every row of the design's "Combinations" table.
func TestConfigCombinations(t *testing.T) {
	dir := configDir(t)
	const priv, peer, psk = "private-key = file:@/c.private\n", "peer-key = file:@/s.public\n", "psk = file:@/psk\n"
	const tun, udp = "tun:t0 a:1", udpClient
	pskKey := pskObfsKey(bytes.Repeat([]byte{9}, 32))
	for _, c := range []struct{ args, file, want, key string }{
		{tun, "", "private-key is not set: tun: needs private-key, peer-key and psk", ""},
		{tun, priv + peer + psk, "", pskKey},
		{udp, "", "", ""},
		{udp, priv + peer + psk, "test.conf line 1: private-key: not supported yet with udp: as LOCAL, only with tun:", ""},
		{udp, "cipher = gcm", "test.conf line 1: cipher: not supported yet with udp: as LOCAL, only with tun:", ""},
		{udp, psk, "test.conf line 1: psk: not supported yet with udp: as LOCAL, only with tun:", ""},
		{tun, "cipher = gcm", "private-key is not set: tun: needs private-key, peer-key and psk", ""},
		{tun, priv + peer + psk + "cipher = gcm", "", pskKey},
		{tun, priv + peer, "psk is not set: it is required with private-key and peer-key; give both ends the same, e.g. from wg genpsk", ""},
		{tun, priv + peer + "psk = derived", "test.conf line 3: psk: derived is not supported yet: give both ends the same key, e.g. from wg genpsk", ""},
		{tun + " -o psk=derived", priv + peer, "argument 4: psk: derived is not supported yet: give both ends the same key, e.g. from wg genpsk", ""},
		{tun, priv + peer + "psk =", "test.conf line 3: psk: the value is empty", ""},
		{udp, "obfs = off", "", ""},
		{tun, priv + peer + psk + "obfs = off", "", ""},
		{udp, "obfs = my key", "", "my key"},
		{tun, priv + peer + psk + "obfs = my key", "", "my key"},
		{udp, "obfs = file:@/obfs", "", "a key"},
		{tun, priv + peer + psk + "obfs = file:@/obfs", "", "a key"},
		{tun, priv + psk, "peer-key is not set: private-key needs it", ""},
		{tun, peer + psk, "private-key is not set: peer-key needs it", ""},
		{"-s tun:t0 :1", priv + peer + psk, "tun-allow is not set: a server with tun: needs the source addresses it allows, e.g. 10.0.0.2/32", ""},
	} {
		s, err := loadLine(dir, c.args, c.file)
		switch {
		case c.want != "":
			if err == nil || err.Error() != c.want {
				t.Errorf("%s with %q: %v; want %s", c.args, c.file, err, c.want)
			}
		case err != nil || s.key != c.key || (s.tunKeys != nil) != (s.tun != ""):
			t.Errorf("%s with %q: %v", c.args, c.file, err)
		}
	}
}

func TestConfigFile(t *testing.T) {
	keys, err := parseConfig("x.conf", []byte("\ufeff# comment\r\n\r\n  fec=20:0:25   # why\r\n\ttarget\t=\t1!\nobfs = a#b = c\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]value{"fec": {"20:0:25", source{file: "x.conf", line: 3}}, "target": {"1!", source{file: "x.conf", line: 4}}, "obfs": {"a#b = c", source{file: "x.conf", line: 5}}}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", keys, want)
	}
	for file, want := range map[string]string{"obfs = off  # why": "off", "obfs = file:/x # why": "file:/x", "# why\nobfs = my#key": "my#key", "psk = x # why": "x"} {
		keys, err := parseConfig("x.conf", []byte(file))
		if err != nil || keys["obfs"].text+keys["psk"].text != want {
			t.Errorf("%q: %v, %v", file, keys, err)
		}
	}
	for _, c := range []struct{ file, want string }{
		{"fec", "want KEY = VALUE"},
		{"= 1", "unknown key"},
		{"Fec = 1", "unknown key"},
		{"fecx = 1", "unknown key"},
		{"fec =", "fec: the value is empty"},
		{"fec = # none", "fec: the value is empty"},
		{"obfs = # none", "obfs: the value is empty"},
		{"obfs = my #key", "obfs: a key can't have a comment behind it; if the # is part of the key, use file:PATH"},
		{"\nobfs = key\t# why", "obfs: a key can't have a comment behind it; if the # is part of the key, use file:PATH"},
		{"\nfec = 20:1\n\nfec = 20:1", "fec is already set in line 2"},
		{"LOCAL = udp:1", "not a key of the config file: LOCAL is the first argument of the command line"},
		{"wire = a:1", "not a key of the config file: WIRE is the second argument of the command line"},
		{"-s = 1", "not a key of the config file: a server is set with -s on the command line"},
		{"drop = 1", "not a key of the config file: it is a debug switch: use -debug drop on the command line"},
		{"pace-obs = 1", "not a key of the config file: it is a debug switch: use -debug pace-obs on the command line"},
		{"debug = drop", "not a key of the config file: -debug is only for the command line"},
		{"peer-max = 20", "peer-max is not a key: leave it out, the other end reports its max"},
	} {
		line := strings.Count(c.file, "\n") + 1
		if _, err := parseConfig("x.conf", []byte(c.file)); err == nil || err.Error() != fmt.Sprintf("x.conf line %d: %s", line, c.want) {
			t.Errorf("%q: %v; want line %d: %s", c.file, err, line, c.want)
		}
	}
}

// Command line over file over default, for every key that can be off and some others.
func TestConfigPrecedence(t *testing.T) {
	dir := configDir(t)
	file := "fec = 10:5\nlog-interval = 1m\nstatus-file = /f\ntrace = a:/f\npace = 5M:9ms\nobfs = file key\nmtu = 1400"
	origin := func(s *config, key string) string { return s.keys[key].from.String() }
	s, err := loadLine(dir, udpClient, file)
	if err != nil || s.k != 10 || s.stats != time.Minute || s.status != "/f" || s.trace != "/f" || s.pace == nil || s.key != "file key" ||
		origin(s, "fec") != "test.conf line 1" || origin(s, "mtu") != "test.conf line 7" || origin(s, "sockbuf") != "default" {
		t.Fatalf("file: %v", err)
	}
	s, err = loadLine(dir, udpClient+" -f 30:1 -f 31:1 -log-interval off -o status-file=off -o trace=off -o pace=off -o obfs=off -o obfs=file:@/obfs -o obfs=off", file)
	if err != nil || s.k != 31 || s.stats != 0 || s.status != "" || s.trace != "" || s.pace != nil || s.key != "" ||
		origin(s, "fec") != "argument 6" || origin(s, "log-interval") != "argument 8" || origin(s, "mtu") != "test.conf line 7" {
		t.Fatalf("command line: %v", err)
	}
	// -f and -o fec= are the same key: the last one counts.
	if s, err = loadLine(dir, udpClient+" -o fec=30:1 -f 31:1 -o fec=32:1", ""); err != nil || s.k != 32 {
		t.Fatalf("-o after -f: %v", err)
	}
	// A value that another one replaces is not checked for its meaning.
	if _, err = loadLine(dir, udpClient+" -f x -f 31:1", "fec = y"); err != nil {
		t.Fatal(err)
	}
}

// Every option of the old form names what replaces it, all of them at once and without its value.
func TestConfigOldOptions(t *testing.T) {
	o, err := parseOptions("fecfwd", nil, new(bytes.Buffer))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	o.flags.VisitAll(func(f *flag.Flag) {
		if f.Name != "s" && f.Name != "f" {
			names = append(names, f.Name)
			b, _ := f.Value.(interface{ IsBoolFlag() bool })
			if old, ok := oldOptions[f.Name]; !ok || old.value != (b == nil) {
				t.Errorf("-%s: %+v, %v", f.Name, old, ok)
			}
		}
	})
	if n := len(names); n != len(oldOptions) && n+1 != len(oldOptions) { // pprof is only in builds that have it
		t.Errorf("%d options, %d in the table", n, len(oldOptions))
	}
	for name, old := range oldOptions {
		want := "argument 2: -" + name + " is not an option any more: " + old.now
		for _, args := range [][]string{{"-s", "-" + name, "MARK"}, {"-s", "-" + name + "=MARK"}, {"-s", "--" + name}} {
			if _, err := parseCommand(args); err == nil || err.Error() != want {
				t.Errorf("%v: %v; want %s", args, err, want)
			}
		}
		// A key it names exists.
		for _, m := range regexp.MustCompile(`the key ([a-z-]+)`).FindAllStringSubmatch(old.now, -1) {
			if keyNamed(m[1]) == nil {
				t.Errorf("-%s: no key %s", name, m[1])
			}
		}
	}
	_, err = parseCommand(strings.Fields("-c -l 127.0.0.1:5 -r MARK:5 -f 20:10 -gso MARK"))
	if err == nil || strings.Count(err.Error(), "\n") != 3 || strings.Contains(err.Error(), "MARK") {
		t.Errorf("%v", err)
	}
}

// describe is what must stay equal when an old command line is converted (issue #94).
func describe(s *settings) string {
	obfs := "off"
	switch {
	case s.tunKeys != nil && s.key == pskObfsKey(s.tunKeys.psk):
		obfs = "derived"
	case s.key != "":
		obfs = "key " + s.key
	}
	role := "client"
	if s.server {
		role = "server"
	}
	steer := "most"
	if s.steer {
		steer = "average"
	}
	d := fmt.Sprintf("%s tun=%q %s>%s payload=%d buf=%d obfs=%s fec=%d:%d:%d short-min=%d gso=%d/%d pipeline=%d/%d timeout=%v stats=%v sockbuf=%d status=%q trace=%s:%s drop=%v local=%s allow=%v",
		role, s.tun, s.listen.text, s.remote.text, s.size.payload, s.size.buf, obfs, s.k, s.min, s.max, s.minPar, s.gsoTx, s.gsoRx, s.pipelineTx, s.pipeline,
		s.timeout, s.stats, s.rcvBuf, s.status, s.traceLeg, s.trace, s.drop, s.localPeer.text, s.tunAllow)
	if s.adaptive {
		d += fmt.Sprintf(" target=%v %s short=%v", s.target, steer, s.shortEps)
	}
	if s.tunKeys != nil {
		d += fmt.Sprintf(" mode=%d", s.tunKeys.mode)
	}
	if p := s.pace; p != nil {
		d += fmt.Sprintf(" pace=%v,%v,%v", p.Rate*8, p.Burst, time.Duration(p.MaxAge))
	}
	return d
}

// Old command lines, their results as of v0.4.1, and the new form. want is fixed: it stays when
// the old parser goes.
//
// Different on purpose, so not in describe:
//   - pace's queue limit is calculated (-pace-max was 8 MiB unless given)
//   - a UDP server's session rate, burst and memory follow from max-sessions
//   - loss reports always carry both extras, and the peer's k and max come from its reports (#93)
//   - a failed first status write doesn't stop fecfwd
//   - without -trace-leg, the leg was the host's name; now it must be given
//   - a TUN client bound to an address or port with -l has no replacement: the port is always free
func TestConfigConversion(t *testing.T) {
	dir := configDir(t)
	const oldKeys = " -tun t0 -tun-private-key @/c.private -tun-peer-key @/s.public -tun-auth-keyfile @/psk"
	const oldHub = " -tun t0 -tun-private-key @/s.private -tun-peer-key @/c.public -tun-auth-keyfile @/psk -tun-allow-src 10.0.0.0/8"
	for _, c := range []struct{ name, old, args, file, want string }{
		{"UDP client", "-c -l 127.0.0.1:5400 -r hub.invalid:51831", udpClient, "",
			`client tun="" 127.0.0.1:5400>hub.invalid:51831 payload=1500 buf=1529 obfs=off fec=20:10:10 short-min=0 gso=1/1 pipeline=1/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[]`},
		{"UDP client, all", "-c -l 127.0.0.1:5400 -r hub.invalid:51831 -f 20:0:25 -target 1 -shorteps 2 -minpar 3 -timeout 8ms -stats 10m -rcvbuf 1048576 -kfile @/obfs -maxpkt 1444 -local-peer 127.0.0.1:51820 -gso -wire-gso -gso-limit 32 -pipeline 2 -pace 50M -pace-delay 20ms -pace-burst 20000 -status /st -trace /tr -trace-leg a -drop 0.1",
			udpClient + " -debug drop=0.1", "fec = 20:0:25\ntarget = 1!\nshort-target = 2\nshort-min = 3\nblock-timeout = 8ms\nlog-interval = 10m\nsockbuf = 1MiB\nobfs = file:@/obfs\nmtu = 1500\nlocal-endpoint = 127.0.0.1:51820\ngso = 32/32\npipeline = /2\npace = 50M:20ms:20000\nstatus-file = /st\ntrace = a:/tr",
			`client tun="" 127.0.0.1:5400>hub.invalid:51831 payload=1444 buf=1473 obfs=key a key fec=20:0:25 short-min=3 gso=32/32 pipeline=1/2 timeout=8ms stats=10m0s sockbuf=1048576 status="/st" trace=a:/tr drop=0.1 local=127.0.0.1:51820 allow=[] target=1 most short=2 pace=5e+07,20000,20ms`},
		{"UDP server, steered", "-s -l :51831 -r 127.0.0.1:51820 -f 20:2:20 -target 1 -steer -k secret -pipeline-tx 2 -gso", "-s udp:127.0.0.1:51820 :51831",
			"fec = 20:2:20\ntarget = 1\nshort-target = off\nobfs = secret\npipeline = 2/\ngso = /64",
			`server tun="" :51831>127.0.0.1:51820 payload=1500 buf=1529 obfs=key secret fec=20:2:20 short-min=2 gso=1/64 pipeline=2/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[] target=1 average short=0`},
		{"UDP client, -maxpkt without -k", "-c -l :5400 -r hub.invalid:1 -maxpkt 1452 -f 20:0:20", "udp::5400 hub.invalid:1", "mtu = 1490\nfec = 20:0:20\nshort-target = off",
			`client tun="" :5400>hub.invalid:1 payload=1452 buf=1481 obfs=off fec=20:0:20 short-min=2 gso=1/1 pipeline=1/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[] target=0.1 most short=0`},
		{"TUN client without -k", "-c -l :0 -r hub.invalid:51840" + oldKeys, tunClient, "obfs = off",
			`client tun="t0" :0>hub.invalid:51840 payload=1422 buf=1473 obfs=off fec=20:10:10 short-min=0 gso=1/1 pipeline=1/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[] mode=` + fmt.Sprint(tunMode("gmac"))},
		{"TUN client with -k -", "-c -l :0 -r hub.invalid:51840 -k - -tun-auth-alg gcm -tun-path-mtu 1492 -wire-gso -f 20:0:25 -target 1 -steer -shorteps 1" + oldKeys, tunClient, "cipher = gcm\nmtu = 1492\ngso = 64/\nfec = 20:0:25\ntarget = 1",
			`client tun="t0" :0>hub.invalid:51840 payload=1396 buf=1465 obfs=derived fec=20:0:25 short-min=2 gso=64/1 pipeline=1/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[] target=1 average short=1 mode=` + fmt.Sprint(tunMode("gcm"))},
		{"TUN server with a key", "-s -l :51840 -k secret -pipeline 2 -pipeline-tx 3 -tun-auth-alg chacha20poly1305" + oldHub, tunServer, "cipher = chacha20poly1305\nobfs = secret\npipeline = 3/2",
			`server tun="t0" :51840> payload=1404 buf=1473 obfs=key secret fec=20:10:10 short-min=0 gso=1/1 pipeline=3/2 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[10.0.0.0/8] mode=` + fmt.Sprint(tunMode("chacha20poly1305"))},
		{"TUN server, small MTU", "-s -l 10.0.0.1:51840 -kfile @/obfs -tun-path-mtu 400" + oldHub, strings.Replace(tunServer, ":51840", "10.0.0.1:51840", 1), "obfs = file:@/obfs\nmtu = 400",
			`server tun="t0" 10.0.0.1:51840> payload=304 buf=373 obfs=key a key fec=20:10:10 short-min=0 gso=1/1 pipeline=1/1 timeout=4ms stats=0s sockbuf=4194304 status="" trace=: drop=0 local= allow=[10.0.0.0/8] mode=` + fmt.Sprint(tunMode("gmac"))},
	} {
		old, err := parseArgs(strings.ReplaceAll(c.old, "@", dir))
		if err != nil {
			t.Errorf("%s: old: %v", c.name, err)
		} else if got := describe(old); got != c.want {
			t.Errorf("%s: old\n got %s\nwant %s", c.name, got, c.want)
		}
		s, err := loadLine(dir, c.args, c.file)
		if err != nil {
			t.Errorf("%s: new: %v", c.name, err)
		} else if got := describe(s.settings); got != c.want {
			t.Errorf("%s: new\n got %s\nwant %s", c.name, got, c.want)
		} else if old != nil && old.tunKeys != nil && fmt.Sprint(old.tunKeys) != fmt.Sprint(s.tunKeys) {
			t.Errorf("%s: other keys", c.name)
		}
	}
}

const marker = "Zq7mArKeRsEcReT"

// A key can end up in any wrong place. No error and no -check shows it.
func TestConfigShowsNoSecret(t *testing.T) {
	dir := configDir(t)
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdefMARKERmarker!!!?"))
	conf := filepath.Join(dir, "x.conf")
	run := func(file string, args ...string) (string, error) {
		if err := os.WriteFile(conf, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		c, err := parseCommand(args)
		if err == nil {
			err = c.runCheck(&out)
		}
		return out.String(), err
	}
	tun := strings.Fields(strings.ReplaceAll(tunClient, "@", dir))
	for _, m := range []string{marker, key} {
		var cases [][]string // the file's text, then the arguments
		ends := []string{"udp::1", "a:2"}
		add := func(file string, args ...string) { cases = append(cases, append([]string{file}, args...)) }
		for _, f := range []string{m, m + " = 1", "= " + m, "fec " + m, "-k = " + m, "wire = " + m, "fec = 2:1\nfec = " + m, "psk = " + m, "obfs = " + m + "\nobfs = " + m, "psk = file:" + m, "psk = file:/" + m, "obfs = file:" + m, "obfs = " + m + " #" + m, "drop = " + m} {
			add(f, append(ends, "-config", conf)...)
			add(f, append(tun, "-config", conf)...)
		}
		for i := range configKeys {
			n := configKeys[i].name
			if n == "status-file" && m == marker || n == "obfs" {
				continue // a valid value: the first would be the file's name
			}
			for _, e := range [][]string{ends, tun, {"-s", "udp:wg:1", ":2"}} {
				add(n+" = "+m, append(e, "-config", conf)...)
				for _, v := range []string{m, "file:" + m, "file:/" + m, m + ":" + m, "1:" + m, "1/" + m} {
					if n == "status-file" || n == "trace" && m == marker && strings.Contains(v, ":") {
						continue
					}
					add("", append(e, "-o", n+"="+v)...)
					add("", append(e, "-o="+n+"="+v)...)
					add("", append(e, "-o", n+"="+v, "-o", n+"="+v)...)
				}
			}
		}
		for _, a := range []string{m, "-" + m, "--" + m, "-" + m + "=1", "-o" + m, "-s=" + m, "-check=" + m, "-o=" + m, "-o=" + m + "=1", "-f=" + m, "-log-interval=" + m, "-config=" + m, "-config=/" + m, "-debug=" + m, "-debug=drop=" + m, "-debug=pipe-prof=" + m, "-debug=pprof=" + m} {
			add("", append(ends, a)...)
			add("", append([]string{a}, ends...)...)
		}
		for name := range oldOptions {
			add("", append(ends, "-"+name+"="+m)...)
			add("", append(ends, "-"+name, m)...)
		}
		for _, e := range [][]string{{m, "a:2"}, {"udp:" + m, "a:2"}, {"tun:" + m + m, "a:2"}, {"udp::1", m}, {"udp::1", "a:" + m}, {"udp::1", "file:" + m}, {"udp::1", "file:/" + m}, {"-s", "udp:a:1", ":" + m}, {"-s", "udp:a:1", "file:/" + m}} {
			add("", e...)
		}
		accepted := 0
		for _, c := range cases {
			out, err := run(c[0], c[1:]...)
			if err == nil { // a value that the command line replaces, or the marker as a public key
				accepted++
			}
			if s := strings.ReplaceAll(strings.ToLower(fmt.Sprint(err)+out), strings.ToLower(dir), ""); strings.Contains(s, strings.ToLower(m)) {
				t.Errorf("%q shows it: %v\n%s", c, err, out)
			}
		}
		if len(cases) < 1000 || accepted > 20 {
			t.Errorf("%d of %d cases accepted", accepted, len(cases))
		}
	}

	// Valid secrets, from the file: -check says only that they are set.
	secrets := []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), marker}
	pub, _ := os.ReadFile(filepath.Join(dir, "s.public.b64"))
	out, err := run(fmt.Sprintf("private-key = %s\npsk = %s\nobfs = %s\npeer-key = %s", secrets[0], secrets[1], secrets[2], pub), "tun:t0", "a:1", "-config", conf)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(secrets, strings.TrimSpace(string(pub))) {
		if strings.Contains(out, s) {
			t.Errorf("%s in\n%s", s, out)
		}
	}
	for _, want := range []string{"private-key     = set  (" + conf + " line 1)", "psk             = set  (" + conf + " line 2)", "obfs            = set  (" + conf + " line 3)", "peer-key        = set  ("} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

func TestConfigCheck(t *testing.T) {
	dir := configDir(t)
	conf := filepath.Join(dir, "x.conf")
	check := func(file string, args string) (string, error) {
		t.Helper()
		if err := os.WriteFile(conf, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := parseCommand(strings.Fields(strings.ReplaceAll(args, "@", dir)))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = c.runCheck(&out)
		return strings.ReplaceAll(out.String(), dir, "@"), err
	}
	out, err := check("mtu = 1500\nobfs = x y\ntarget = 1\nstatus-file = "+dir+"/st", "-check udp::1 file:@/wire -config @/x.conf -f 20:0:25 -debug drop=0.5,pipe-prof")
	want := `role: client
LOCAL           = udp::1  (argument 2)
WIRE            = file:@/wire  (argument 3)
address in WIRE's file: hub.invalid:5
fec             = 20:0:25  (argument 7)
target          = 1  (@/x.conf line 3)
private-key     = not set  (default)
peer-key        = not set  (default)
psk             = not set  (default)
cipher          = not set  (default)
tun-allow       = not set  (default)
mtu             = 1500  (@/x.conf line 1)
obfs            = set  (@/x.conf line 2)
gso             = 1/1  (default)
pipeline        = 1/1  (default)
log-interval    = off  (default)
status-file     = @/st  (@/x.conf line 4)
trace           = off  (default)
short-target    = 1  (default)
short-min       = 2  (default)
block-timeout   = 4ms  (default)
pace            = off  (default)
trace-buf       = 2MiB  (default)
trace-min-free  = 1GiB  (default)
sockbuf         = 4MiB  (default)
local-endpoint  = not set  (default)
max-sessions    = not set  (default)
-debug drop     = 0.5  (argument 9)
-debug pipe-prof = on  (argument 9)
largest UDP payload from the local program: 1444 bytes; if it is WireGuard, its MTU can be at most 1412
`
	if err != nil || out != want {
		t.Errorf("%v\n got %s\nwant %s", err, out, want)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".fecfwd*")); left != nil {
		t.Errorf("left %v", left)
	}

	// Warnings.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(conf, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err = check("obfs = x\nstatus-file = "+dir+"/none/st\ntarget = 1", "udp::1 a:1 -config @/x.conf")
	for _, w := range []string{"warning: @/x.conf: it has a secret and everyone can read it; use chmod o-r\n", "warning: @/x.conf line 2: status-file: can't write to its directory as this user\n",
		"warning: @/x.conf line 3: target: no effect with fixed parity; it needs fec = K:MIN:MAX\n", "target          = 1 (no effect: fec is fixed)  ("} {
		if err != nil || !strings.Contains(out, w) {
			t.Errorf("%v, no %q in\n%s", err, w, out)
		}
	}
	if out, err = check("obfs = file:"+dir+"/obfs", "udp::1 a:1 -config @/x.conf"); err != nil || strings.Contains(out, "warning") {
		t.Errorf("%v\n%s", err, out)
	}
	out, err = check("", tunClient)
	for _, w := range []string{"obfs            = derived  (default)\n", "tun-allow       = all  (default)\n", "largest MTU for t0: 1404\n", "warning: LOCAL: the device doesn't exist here (yet), so its MTU isn't checked\n"} {
		if err != nil || !strings.Contains(out, w) {
			t.Errorf("%v, no %q in\n%s", err, w, out)
		}
	}
	s, err := loadLine(dir, tunClient, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.deviceMTU(1404); err != nil {
		t.Error(err)
	}
	if err := s.deviceMTU(1405); err == nil || err.Error() != "argument 7: LOCAL: the device's MTU is 1405, it can be at most 1404 with these settings" {
		t.Error(err)
	}
}

// Loading and checking set no globals, so a reload can prepare new settings next to those in use.
func TestConfigHasNoEffect(t *testing.T) {
	dir := configDir(t)
	globals := func() []any {
		return []any{conf, tunAuth, ob, trc, pm, gsoOn, shortTbl == nil, maxPayload, maxInner, maxRecv, bufSize}
	}
	before := globals()
	for _, a := range []string{udpClient, udpServer, tunClient, tunServer} {
		s, err := loadLine(dir, adaptive+a+" -debug pace-obs,pipe-prof", "pace = 5M:9ms\ngso = 64/\ntrace = a:"+dir+"/tr\nstatus-file = "+dir+"/st\nmtu = 1300")
		if err != nil {
			t.Fatal(err)
		}
		s.print(new(bytes.Buffer))
		s.machine()
	}
	if after := globals(); !slices.Equal(after, before) {
		t.Errorf("%v, before %v", after, before)
	}
	for _, f := range []string{"tr", "st"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// checkInputError: an error is one of ours, on one line, and doesn't show the marker.
func checkInputError(t *testing.T, err error) {
	t.Helper()
	var ie *inputError
	if !errors.As(err, &ie) || strings.Contains(err.Error(), marker) || strings.ContainsAny(err.Error(), "\n\r") {
		t.Fatalf("%q", err)
	}
}

// FuzzConfigFile: any text as a config file, in the four setups. @ stands for a secret. An error
// names a line and never shows the secret, nor does -check; settings that are accepted are within
// the limits that start relies on.
func FuzzConfigFile(f *testing.F) {
	for _, s := range []string{
		"fec = 20:0:25\ntarget = 1!\nmtu = 1492\n", "psk = @\nobfs = @", "@ = @", "fec = @\n@", "pace = 500M:100ms:128KiB\ngso = 64/\npipeline = /2",
		"trace = @:@\nstatus-file = off\ntrace-buf = 1MiB", "max-sessions = 64:8\nlocal-endpoint = @:5\nsockbuf = 1", "# @\n\n\ufefffec=2:253", "cipher = gcm\ntun-allow = 10.0.0.0/8, @",
	} {
		f.Add([]byte(s))
	}
	dir := configDir(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		if bytes.Contains(b, []byte("file:")) {
			t.Skip() // could name any file of this machine
		}
		keys, err := parseConfig("x.conf", bytes.ReplaceAll(b, []byte("@"), []byte(marker)))
		if err != nil {
			checkInputError(t, err)
			if !strings.HasPrefix(err.Error(), "x.conf line ") {
				t.Fatal(err)
			}
			return
		}
		for _, a := range []string{udpClient, udpServer, tunClient, tunServer} {
			c, err := parseCommand(strings.Fields(strings.ReplaceAll(a, "@", dir)))
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.with(keys)
			if err != nil {
				checkInputError(t, err)
				continue
			}
			z := s.size
			if s.k < 2 || s.min < 0 || s.min > s.max || s.k+s.max > maxShards || z.payload < 1 || z.inner+obfsOvh*min(1, len(s.key)) > 65507 || z.buf <= z.inner ||
				s.target <= 0 || s.target >= 100 || s.shortEps < 0 || s.shortEps >= 100 || s.minPar < 0 || s.timeout <= 0 || s.rcvBuf < 1 || s.traceBuf < traceChunk ||
				s.maxSessions < 1 || s.maxSessionsIP < 1 || s.serverRXBytes < z.buf || s.pace != nil && s.pace.Check() != nil || (s.tun != "") != (s.tunKeys != nil) {
				t.Fatalf("%+v", s.settings)
			}
			if s.tun != "" && z.inner+tunOverhead+28 > s.tunPathMTU {
				t.Fatalf("payload %d with MTU %d", z.payload, s.tunPathMTU)
			}
			for _, k := range []string{"private-key", "peer-key", "psk", "obfs"} {
				if strings.Contains(s.shown(k), marker) {
					t.Fatalf("%s shown", k)
				}
			}
		}
	})
}

// FuzzWireFile: any text as a WIRE file. What is accepted is one HOST:PORT that start can use, and
// reading it again gives the same.
func FuzzWireFile(f *testing.F) {
	for _, s := range []string{"hub.invalid:5\n", " 1.2.3.4:51840 ", "a:1\nb:2", "[::1]:5", "", ":5", "a:0", "@", "@:@", "1.2.3:5", "a\x00b:5", "file:/x:5"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v := parseWireFile(b)
		e, host, ok := hostPort(v)
		if !ok {
			return
		}
		if strings.ContainsAny(v, " \n/") || !printable(v) || e.known == nil {
			t.Fatalf("%q accepted", v)
		}
		again, host2, ok := hostPort(e.text)
		if !ok || host2 != host || again.text != e.text {
			t.Fatalf("%q, then %q", e.text, again.text)
		}
		if e.addr != nil && (e.addr.IP.To4() == nil && e.addr.IP != nil || host == (e.addr.IP == nil || e.addr.IP.IsUnspecified())) {
			t.Fatalf("%q: %v, host %v", v, e.addr, host)
		}
	})
}
