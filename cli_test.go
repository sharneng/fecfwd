package main

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The command line's errors, exit codes and output, through the real main() in a child process
// (issue #92). The expected texts are those of 2e09c61: the table passed there first.

// TestMain runs the program itself instead of the tests when a test started it so.
func TestMain(m *testing.M) {
	if os.Getenv("FECFWD_TEST_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runMain runs the program with args and returns its exit code, stdout and stderr. A command
// line that starts forwarding is killed after a while: code -1.
func runMain(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), "FECFWD_TEST_MAIN=1")
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(20*time.Second, func() { c.Process.Kill() })
	defer kill.Stop()
	err := c.Wait()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return c.ProcessState.ExitCode(), o.String(), e.String()
}

// tunTestKeys writes both ends' keys into dir: c.private, c.public, s.private, s.public, psk.
func tunTestKeys(t *testing.T, dir string) {
	t.Helper()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i, n := range []string{"c", "s"} {
		k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		write(n+".private", k.Bytes())
		write(n+".public", k.PublicKey().Bytes())
	}
	write("psk", bytes.Repeat([]byte{9}, 32))
}

func TestCommandLineErrors(t *testing.T) {
	dir := t.TempDir()
	tunTestKeys(t, dir)
	for name, b := range map[string]string{"short": "x", "zero": strings.Repeat("\x00", 32), "blank": " \n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const (
		udpC = "-c -l 127.0.0.1:0 -r 127.0.0.1:9 "
		udpS = "-s -l 127.0.0.1:0 -r 127.0.0.1:9 "
		tunC = "-c -l :0 -r 127.0.0.1:9 -tun t0 -tun-private-key @/c.private -tun-peer-key @/s.public -tun-auth-keyfile @/psk "
		tunS = "-s -l :9 -tun t0 -tun-private-key @/s.private -tun-peer-key @/c.public -tun-auth-keyfile @/psk "
		bare = "-c -l :9 -r 127.0.0.1:9 -tun t0 "
	)
	for _, c := range []struct{ args, want string }{ // @: the key directory
		// main
		{udpC + "-f 20", `-f "20": want k:m or k:min:max`},
		{udpC + "-f 20:x", `-f "20:x": strconv.Atoi: parsing "x": invalid syntax`},
		{udpC + "-f 1:1", `-f "1:1": want k >= 2, 0 <= min <= max, k+max <= 255`},
		{udpC + "-target 0", "-target 0: want a percentage between 0 and 100, e.g. 0.1"},
		{udpC + "-target 100", "-target 100: want a percentage between 0 and 100, e.g. 0.1"},
		{udpC + "-maxpkt 0", "-maxpkt 0: want 1..65479"},
		{udpC + "-maxpkt 65480", "-maxpkt 65480: want 1..65479"},
		{udpS + "-max-sessions 0", "-max-sessions and -max-sessions-per-ip must be positive"},
		{udpS + "-max-sessions-per-ip -1", "-max-sessions and -max-sessions-per-ip must be positive"},
		{udpS + "-session-rate 0", "-session-rate and -session-burst must be positive, with a burst duration that fits in time.Duration"},
		{udpS + "-session-rate 1 -session-burst 9223372037", "-session-rate and -session-burst must be positive, with a burst duration that fits in time.Duration"},
		{udpS + "-server-rx-bytes 5", "-server-rx-bytes must allow at least one 1529-byte packet buffer"},
		{udpS + "-pipeline 2", "-pipeline 2: client only (-c) for now"},
		{udpC + "-shorteps -1", "-shorteps -1: want a percentage between 0 (off) and 100, e.g. 0.1"},
		{udpC + "-shorteps 100", "-shorteps 100: want a percentage between 0 (off) and 100, e.g. 0.1"},
		{udpC + "-steer", "-steer needs adaptive FEC (-f k:min:max with min < max)"},
		{udpC + "-report-classes 1", "-report-classes 1: want the peer's data packets per full block (its -f k), 2..254, or 0 for off"},
		{udpC + "-report-classes 255", "-report-classes 255: want the peer's data packets per full block (its -f k), 2..254, or 0 for off"},
		{udpC + "-shorteps 1", "-shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss"},
		{udpC + "-peer-max 255", "-peer-max 255: want 0..254"},
		{udpC + "-peer-max -1", "-peer-max -1: want 0..254"},
		{udpC + "-minpar -2", "-minpar -2: want 0..255, or -1 for the default"},
		{udpC + "-minpar 256", "-minpar 256: want 0..255, or -1 for the default"},
		{udpC + "-kfile @/none", "open @/none: no such file or directory"},
		{udpC + "-kfile @/blank -k x", "-kfile @/blank: empty"},
		{udpC + "-k -", "-k -: derives the key from the TUN preshared key; needs -tun with -tun-auth-keyfile"},
		// resolveLocalPeer
		{udpS + "-local-peer 127.0.0.1:5", "-local-peer requires UDP client mode (-c without -tun)"},
		{tunC + "-local-peer 127.0.0.1:5", "-local-peer requires UDP client mode (-c without -tun)"},
		{udpC + "-local-peer 127.0.0.1", `-local-peer "127.0.0.1": address 127.0.0.1: missing port in address`},
		{udpC + "-local-peer 127.0.0.1:65536", `-local-peer "127.0.0.1:65536": address 65536: invalid port`},
		{udpC + "-local-peer [::1]:5", `-local-peer "[::1]:5": address ::1: no suitable address found`},
		{udpC + "-local-peer 127.0.0.1:0", `-local-peer "127.0.0.1:0": want a unicast IPv4 address and nonzero UDP port`},
		{udpC + "-local-peer localhost:0 -f 9", `-local-peer "localhost:0": want a unicast IPv4 address and nonzero UDP port`},
		{udpC + "-local-peer localhost: -f 9", `-local-peer "localhost:": want a unicast IPv4 address and nonzero UDP port`},
		{udpC + "-local-peer 0.0.0.0:domain -f 9", `-local-peer "0.0.0.0:domain": want a unicast IPv4 address and nonzero UDP port`},
		{udpC + "-local-peer :5", `-local-peer ":5": want a unicast IPv4 address and nonzero UDP port`},
		// tunSetup
		{udpC + "-tun-path-mtu 1400", "TUN options require -tun"},
		{udpC + "-tun-auth-alg gcm", "TUN options require -tun"},
		{tunC + "-gso", "-tun does not support local UDP -gso; use -wire-gso"},
		{bare + "-tun-unsafe -k -", "-k - derives the key from the TUN preshared key: not with -tun-unsafe"},
		{tunC + "-tun-auth-alg x", "-tun-auth-alg must be gmac, gcm, poly1305 or chacha20poly1305"},
		{tunC + "-tun-allow-src 10.0.0.1/33", `-tun-allow-src: invalid IPv4 prefix "10.0.0.1/33"`},
		{tunC + "-tun-allow-src 10.0.0.1/32,::1/128", `-tun-allow-src: invalid IPv4 prefix "::1/128"`},
		{tunC + "-tun-unsafe", "-tun-unsafe cannot use authentication options"},
		{bare, "-tun requires -tun-private-key, -tun-peer-key and -tun-auth-keyfile"},
		{tunS, "authenticated hub requires -tun-allow-src"},
		{tunC + "-tun-private-key @/none", "open @/none: no such file or directory"},
		{tunC + "-tun-private-key @/short", "@/short must contain exactly 32 binary bytes"},
		{tunC + "-tun-peer-key @/none", "open @/none: no such file or directory"},
		{tunC + "-tun-peer-key @/zero", "invalid TUN peer key: crypto/ecdh: bad X25519 remote ECDH input: low order point"},
		{tunC + "-tun-auth-keyfile @/short", "@/short must contain exactly 32 binary bytes"},
		{tunC + "-tun-peer-key @/c.public", "TUN local and peer static keys must differ"},
		{tunC + "-tun-path-mtu 170 -maxpkt 68", "-tun-path-mtu 170: below the 172-byte handshake initiation (IPv4/UDP included)"},
		{tunC + "-maxpkt 1500", "-maxpkt 1500 exceeds TUN path budget (inner IP minimum 68; WAN MTU 1500, overhead 78)"},
		{tunC + "-tun-path-mtu 65536 -maxpkt 1300", "-maxpkt 1300 exceeds TUN path budget (inner IP minimum 68; WAN MTU 65536, overhead 78)"},
		{tunC + "-tun-wire-trace-max 5000", "-tun-wire-trace-max requires -tun-wire-trace"},
		{tunC + "-tun-wire-trace @/w -tun-wire-trace-max 4095", "-tun-wire-trace-max must be at least 4096 bytes"},
		// paceSetup
		{udpC + "-pace-obs", "-pace-obs needs -pace"},
		{udpC + "-pace x", `-pace x: want a rate of at least 1M bit/s (want a positive rate in bit/s, e.g. 500M)`},
		{udpC + "-pace 1k", "-pace 1k: want a rate of at least 1M bit/s (<nil>)"},
		{udpC + "-pace 5M -pace-delay 0s", "-pace-delay 0s: want a positive duration"},
		{udpC + "-pace 5M -pace-burst 5", "-pace-burst 5, -pace-max 8388608: want 1575 <= burst <= max"},
		{udpC + "-pace 5M -pace-max 5", "-pace-burst 16384, -pace-max 5: want 1575 <= burst <= max"},
		// parsePipeline, parsePipelineTx, parseGSO
		{udpC + "-pipeline 4", `-pipeline "4": want off, 2 or 3`},
		{udpC + "-pipeline-tx x", `-pipeline-tx "x": want off, 2 or 3`},
		{udpC + "-pipeline-tx 2 -trace @/tr", "-pipeline-tx: not with -trace"},
		{udpC + "-pipeline-tx 3 -pace 5M", "-pipeline-tx: not with -pace or -pace-obs (the writing stage doesn't own the pacer yet, #46)"},
		{udpC + "-gso -gso-limit 1", "-gso-limit 1: want 2..64"},
		{udpC + "-wire-gso -gso-limit 65", "-gso-limit 65: want 2..64"},
		// the endpoints
		{"-c -l 127.0.0.1 -r 127.0.0.1:9", "address 127.0.0.1: missing port in address"},
		{"-c -l 127.0.0.1:0 -r 127.0.0.1:99999", "address 99999: invalid port"},
		{"-s -l 127.0.0.1:0 -r [::1]:9", "address ::1: no suitable address found"},
		{"-c -l :0 -r 127.0.0.1:9 -tun t0 -tun-unsafe", "-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port"},
		{tunC + "-r :9", "-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port"},
		{tunS + "-tun-allow-src 10.0.0.1/32 -l :0", "-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port"},
		// several wrong options: the first check wins
		{udpC + "-peer-max 999 -minpar 999 -shorteps 1 -f 9", `-f "9": want k:m or k:min:max`},
		{udpC + "-k - -peer-max 999 -minpar 999", "-peer-max 999: want 0..254"},
	} {
		t.Run(c.args, func(t *testing.T) {
			t.Parallel()
			at := func(s string) string { return strings.ReplaceAll(s, "@", dir) }
			var args []string
			for _, a := range strings.Fields(c.args) {
				args = append(args, at(a))
			}
			code, out, errs := runMain(t, args...)
			// -pace's own line may come first, when another option is wrong
			var lines []string
			for l := range strings.Lines(errs) {
				if !strings.HasPrefix(l, "pace: ceiling") {
					lines = append(lines, l)
				}
			}
			if got := strings.Join(lines, ""); code != 1 || out != "" || got != at(c.want)+"\n" {
				t.Errorf("exit %d, stdout %q, stderr %q\nwant exit 1, stderr %q", code, out, got, at(c.want))
			}
		})
	}
}

func TestCommandLineUsage(t *testing.T) {
	_, _, help := runMain(t, "-h")
	head, options, ok := strings.Cut(help, "\n")
	if !ok || head != "Usage of "+os.Args[0]+":" || !strings.Contains(options, "  -c\tclient mode") {
		t.Fatalf("-h prints %.200q", help)
	}
	const usage = "usage: fecfwd -c|-s -l host:port -r host:port [-f k:m | k:min:max]\n"
	for _, c := range []struct {
		args string
		code int
		want string
	}{
		{"-h", 0, help},
		{"-nosuch", 2, "flag provided but not defined: -nosuch\n" + help},
		{"-timeout x", 2, "invalid value \"x\" for flag -timeout: parse error\n" + help},
		{"", 2, usage + options},
		{"-c -l :0", 2, usage + options},
		{"-c -r 127.0.0.1:9", 2, usage + options},
		{"-l :0 -r 127.0.0.1:9", 2, usage + options},
		{"-c -s -l :0 -r 127.0.0.1:9", 2, usage + options},
		{"plain -c -l :0 -r 127.0.0.1:9", 2, usage + options}, // options after an argument aren't read
	} {
		if code, out, errs := runMain(t, strings.Fields(c.args)...); code != c.code || out != "" || errs != c.want {
			t.Errorf("%q: exit %d, stdout %q, stderr %.300q; want exit %d, %.300q", c.args, code, out, errs, c.code, c.want)
		}
	}
}
