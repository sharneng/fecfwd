package main

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The program as a whole, through the real main() in a child process: exit codes, what goes to
// stdout and stderr, and what it does while it runs (issue #94).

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
func tunTestKeys(t testing.TB, dir string) {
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

// captureLog returns what f logs.
func captureLog(f func()) string {
	var b bytes.Buffer
	flags := log.Flags()
	log.SetOutput(&b)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	}()
	f()
	return b.String()
}

func TestCommandLine(t *testing.T) {
	dir := configDir(t)
	conf := filepath.Join(dir, "x.conf")
	if err := os.WriteFile(conf, []byte("fec = 20:0:25\nobfs = "+marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args           string
		code           int
		stdout, stderr string // "": nothing; stdout: contained in it
	}{
		{"-h", 0, usageLine, ""},
		{"udp::1 a:2 -h", 0, "Keys, for the config file and -o", ""},
		{"", 1, "", "want two arguments, LOCAL and WIRE, not 0\n" + usageLine + "\n"},
		{"udp::1 a:2 -" + marker, 1, "", "argument 3: unknown option\n"},
		{"udp::1 a:2 -o wire=" + marker, 1, "", "argument 4: not a key: WIRE is the second argument of the command line\n"},
		{"udp::1 a:2 -o=psk=" + marker, 1, "", "argument 3: psk: a secret on the command line can be seen by everyone (ps): use psk=file:PATH, or the config file\n"},
		{"udp::1 a:2 -config " + marker, 1, "", "argument 4: -config: file not found\n"},
		{"udp::1 file:/" + marker, 1, "", "argument 2: WIRE: file not found\n"},
		{"-c -l :1 -k=" + marker, 1, "", "argument 1: -c is not an option any more: " + oldOptions["c"].now + "\nargument 2: -l is not an option any more: " + oldOptions["l"].now +
			"\nargument 4: -k is not an option any more: " + oldOptions["k"].now + "\n"},
		{"-check udp::1 a:2 -config " + conf, 0, "obfs            = set  (" + conf + " line 2)\n", ""},
		{"-check udp::1 a:2 -f x -config " + conf, 1, "", "argument 5: fec: want K:M or K:MIN:MAX\n"},
		{"udp::1 " + marker + ".invalid:5", 1, "", "WIRE: its host wasn't found\n"},
		{"udp:127.0.0.1:0 1.2.3.4:5 -o local-endpoint=" + marker + ".invalid:5", 1, "", "local-endpoint: its host wasn't found\n"},
	} {
		t.Run(c.args, func(t *testing.T) {
			t.Parallel()
			code, out, errs := runMain(t, strings.Fields(c.args)...)
			if strings.Contains(errs, "lookup") || strings.Contains(errs, "looking up") {
				t.Logf("no resolver here: %s", errs)
				errs = c.stderr
			}
			if code != c.code || errs != c.stderr || !strings.Contains(out, c.stdout) || c.stdout == "" && out != "" {
				t.Errorf("exit %d, stdout %q, stderr %q\nwant exit %d, stdout with %q, stderr %q", code, out, errs, c.code, c.stdout, c.stderr)
			}
			if strings.Contains(out+errs, marker) {
				t.Errorf("shows the secret: %q %q", out, errs)
			}
		})
	}
}

// syncBuf is a process's output that the test reads while it runs.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// A client whose status file can't be written at first: traffic flows, the summary line shows the
// failure until a write succeeds. SIGHUP and SIGUSR1 don't stop it. The log and the status file
// have the address that WIRE's file gives, and none of it has a secret.
func TestRunningClient(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals")
	}
	dir := t.TempDir()
	server, free := udp(t), udp(t)
	local := free.LocalAddr().(*net.UDPAddr)
	free.Close()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	statusDir := filepath.Join(dir, "missing")
	wire := write("wire", server.LocalAddr().String()+"\n")
	conf := write("x.conf", "obfs = "+marker+"\nlog-interval = 100ms\nstatus-file = "+statusDir+"/st\nfec = 2:0:1\ntarget = 2\n")
	cmd := exec.Command(os.Args[0], "-config", conf, "udp:"+local.String(), "file:"+wire)
	cmd.Env = append(os.Environ(), "FECFWD_TEST_MAIN=1")
	var out syncBuf
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(out.String())
		}
	}()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no %s", what)
			}
		}
	}
	flows := func() bool {
		c, err := net.DialUDP("udp4", nil, local)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write([]byte("hello"))
		server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _, err = server.ReadFromUDP(make([]byte, 2000))
		return err == nil
	}
	logged := func(s string) func() bool { return func() bool { return strings.Contains(out.String(), s) } }
	last := func() string {
		l := strings.Split(strings.TrimSpace(out.String()), "\n")
		return l[len(l)-1]
	}
	const failure = " | status-file: can't write"
	wait("packet at the server", flows)
	wait("failure in the summary line", func() bool { return strings.Contains(last(), failure) })
	for sig, text := range map[os.Signal]string{syscall.SIGHUP: "reload: nothing changed", testSIGUSR1: "SIGUSR1: moving to another address is not supported yet"} {
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		wait(text, logged(text))
	}
	wait("packet after the signals", flows)
	// The failing status file doesn't stop a reload, and has its values later.
	if err := replaceFile(conf, "obfs = "+marker+"\nlog-interval = 100ms\nstatus-file = "+statusDir+"/st\nfec = 2:0:3\ntarget = 2\n"); err != nil {
		t.Fatal(err)
	}
	cmd.Process.Signal(syscall.SIGHUP)
	wait("reload", logged("reload: fec 2:0:1 -> 2:0:3\n"))
	wait("packet after the reload", flows)

	if err := os.Mkdir(statusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wait("later success", logged("status-file: writing again"))
	wait("summary line without the failure", func() bool { l := last(); return strings.HasPrefix(l, "in ") && !strings.Contains(l, failure) })
	b, err := os.ReadFile(filepath.Join(statusDir, "st"))
	if err != nil || !strings.Contains(string(b), " wire="+server.LocalAddr().String()) || !strings.Contains(string(b), " par_max=3") {
		t.Errorf("status %q, %v", b, err)
	}
	for _, want := range []string{"client: LOCAL udp:" + local.String() + ", WIRE " + server.LocalAddr().String() + "\n", "must match at both ends: mtu not set, obfs set\n", "fec 2:0:1, target 2% on average, short-target 2%\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in the log", want)
		}
	}
	if strings.Contains(out.String()+string(b), marker) {
		t.Error("the secret is shown")
	}
	if n := strings.Count(out.String(), "status-file: open"); n != 1 {
		t.Errorf("the failure is logged %d times, want 1", n)
	}
}
