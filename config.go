package main

// The command line and config file (issue #94; design in issue #88).
//
//	parseCommand   arguments -> command: the values as given, and where
//	command.load   reads the config file and validates -> config, which has the settings
//	start          settings -> a running process (main.go)
//
// load can run again with the same command, which is what a reload needs (issue #95). Neither
// opens sockets, looks up names or sets globals.
//
// No message about bad input repeats it: a key can end up in any wrong place. So every error here
// is an inputError: where the problem is, and what kind it is, in this file's own words. It can
// name options and keys that fecfwd knows, never what was given, nor the text of an error from a
// library.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// source says where a value came from.
type source struct {
	file string // the config file's name, "" for others
	line int    // in it
	arg  int    // the argument's number, from 1
}

func (s source) String() string {
	switch {
	case s.line > 0:
		return fmt.Sprintf("%s line %d", s.file, s.line)
	case s.arg > 0:
		return fmt.Sprintf("argument %d", s.arg)
	}
	return "default"
}

// value is a setting as given.
type value struct {
	text string
	from source
}

// inputError is a problem in what the user gave. what must not contain any of it.
type inputError struct{ where, what string }

func (e *inputError) Error() string {
	if e.where == "" {
		return e.what
	}
	return e.where + ": " + e.what
}

func (s source) errorf(what string, a ...any) error {
	return &inputError{s.String(), fmt.Sprintf(what, a...)}
}

// errorf is about the value of key.
func (v value) errorf(key, what string, a ...any) error {
	return v.from.errorf(key+": "+what, a...)
}

// command is a parsed command line.
type command struct {
	server, check bool
	configFile    value
	local, wire   value
	keys          map[string]value // set with -o, -f and -log-interval
	debug         map[string]value
}

// optionHelp is the command line's options, for the help. -o, -f and -log-interval set keys.
var optionHelp = []struct{ name, help string }{
	{"-s", "server: WIRE is the local address to listen on. Without it, fecfwd is a client and WIRE is the server"},
	{"-config FILE", "read settings from FILE, lines of key = value"},
	{"-check", "check the settings, print them and exit; give it the same arguments as the real command"},
	{"-f FEC", "same as -o fec=FEC"},
	{"-log-interval TIME", "same as -o log-interval=TIME"},
	{"-o KEY=VALUE", "set any key of the config file; can be repeated"},
	{"-debug NAME[=VALUE],...", "test and diagnostic switches"},
	{"-h", "this help"},
}

const usageLine = "usage: fecfwd [-s] [options] LOCAL WIRE"

// debugHelp is the -debug switches. value: what the switch takes, "" for nothing.
var debugHelp = []struct{ name, value, help string }{
	{"drop", "SHARE", "drop this share (0..1) of the received FEC packets"},
	{"pipe-prof", "", "per-stage times of the pipeline in the summary line"},
	{"pace-obs", "", "pacer observations in the summary line and the trace; needs pace"},
	{"pprof", "ADDRESS", "serve Go's profiler; only in builds with -tags pprof"},
}

// oldOption is an option of the versions before v1: whether it took a value, and what to do now.
type oldOption struct {
	value bool
	now   string
}

var oldOptions = map[string]oldOption{
	"c":                   {false, "leave it out, a client is the default"},
	"l":                   {true, "give the address as LOCAL or WIRE; a client that listened on it only for WIRE needs none"},
	"r":                   {true, "give the address as WIRE, or as LOCAL on a server"},
	"tun":                 {true, "use tun:DEVICE as LOCAL"},
	"local-peer":          {true, "use the key local-endpoint"},
	"target":              {true, "use the key target; to keep the same meaning, add ! after the number (without -steer)"},
	"steer":               {false, "use the key target with a number without !"},
	"timeout":             {true, "use the key block-timeout"},
	"stats":               {true, "use -log-interval or the key log-interval"},
	"drop":                {true, "use -debug drop=SHARE"},
	"rcvbuf":              {true, "use the key sockbuf"},
	"k":                   {true, "use the key obfs, in the config file or as file:PATH; for a key derived from psk (-k -), leave obfs out"},
	"kfile":               {true, "use the key obfs with file:PATH"},
	"max-sessions":        {true, "use the key max-sessions"},
	"max-sessions-per-ip": {true, "use the key max-sessions, as TOTAL:PER-IP"},
	"session-rate":        {true, "leave it out, it is built in"},
	"session-burst":       {true, "leave it out, it follows from the key max-sessions"},
	"server-rx-bytes":     {true, "leave it out, it follows from the key max-sessions"},
	"maxpkt":              {true, "use the key mtu, larger by 38, or by 56 with obfs; with tun: the WAN's MTU"},
	"shorteps":            {true, "use the key short-target"},
	"minpar":              {true, "use the key short-min"},
	"report-classes":      {true, "leave it out, it works by itself"},
	"report-target":       {false, "leave it out, it works by itself"},
	"peer-max":            {true, "leave it out, the other end reports its max"},
	"wire-gso":            {false, "use the key gso, as 64/"},
	"gso":                 {false, "use the key gso, as /64"},
	"gso-limit":           {true, "use the key gso, as TX/RX"},
	"pace-obs":            {false, "use -debug pace-obs"},
	"pace":                {true, "use the key pace, as RATE:DELAY"},
	"pace-delay":          {true, "use the key pace, as RATE:DELAY"},
	"pace-burst":          {true, "use the key pace, as RATE:DELAY:BURST"},
	"pace-max":            {true, "leave it out, it follows from the key pace"},
	"pipeline":            {true, "use the key pipeline, as /N"},
	"pipeline-tx":         {true, "use the key pipeline, as N/"},
	"pipe-prof":           {false, "use -debug pipe-prof"},
	"status":              {true, "use the key status-file"},
	"status-optional":     {false, "leave it out, a failed write never stops fecfwd"},
	"trace":               {true, "use the key trace, as LEG:DIR"},
	"trace-leg":           {true, "use the key trace, as LEG:DIR"},
	"trace-buf":           {true, "use the key trace-buf"},
	"trace-min-free":      {true, "use the key trace-min-free"},
	"tun-auth-keyfile":    {true, "use the key psk with file:PATH"},
	"tun-private-key":     {true, "use the key private-key with file:PATH"},
	"tun-peer-key":        {true, "use the key peer-key with file:PATH"},
	"tun-auth-alg":        {true, "use the key cipher"},
	"tun-path-mtu":        {true, "use the key mtu"},
	"tun-allow-src":       {true, "use the key tun-allow"},
	"tun-unsafe":          {false, "it was removed without a replacement"},
	"tun-wire-trace":      {true, "it was removed without a replacement"},
	"tun-wire-trace-max":  {true, "it was removed without a replacement"},
	"pprof":               {true, "use -debug pprof=ADDRESS"},
}

// notInFile says where something belongs that the config file can't have.
var notInFile = map[string]string{
	"local": "LOCAL is the first argument of the command line", "wire": "WIRE is the second argument of the command line",
	"s": "a server is set with -s on the command line", "server": "a server is set with -s on the command line",
	"config": "-config is only for the command line", "check": "-check is only for the command line", "debug": "-debug is only for the command line",
}

func init() {
	for _, d := range debugHelp {
		notInFile[d.name] = "it is a debug switch: use -debug " + d.name + " on the command line"
	}
}

// errHelp: -h was given.
var errHelp = errors.New("help")

// parseCommand reads the arguments after the program's name. Options can stand before and after
// LOCAL and WIRE; after "--" there are only those two. It returns errHelp for -h.
func parseCommand(args []string) (*command, error) {
	c := &command{keys: map[string]value{}, debug: map[string]value{}}
	var ends []value
	var old []error
	options := true
	for i := 0; i < len(args); i++ {
		at := source{arg: i + 1}
		a := args[i]
		if !options || len(a) < 2 || a[0] != '-' {
			ends = append(ends, value{a, at})
			continue
		}
		if a == "--" {
			options = false
			continue
		}
		name, val, attached := strings.Cut(strings.TrimPrefix(a[1:], "-"), "=")
		// take is the option's value, attached or in the next argument.
		take := func() (value, error) {
			v := value{val, at}
			if !attached {
				if i++; i >= len(args) {
					return v, at.errorf("-%s: the value is missing", name)
				}
				v = value{args[i], source{arg: i + 1}}
			}
			if v.text == "" {
				return v, v.from.errorf("-%s: the value is empty", name)
			}
			return v, nil
		}
		var v value
		var err error
		switch name {
		case "s", "check", "h", "help":
			if attached {
				return nil, at.errorf("-%s takes no value", name)
			}
			switch name {
			case "s":
				c.server = true
			case "check":
				c.check = true
			default:
				return nil, errHelp
			}
		case "config":
			if v, err = take(); err == nil && c.configFile.text != "" {
				err = v.from.errorf("-config is given twice")
			} else if err == nil && !printable(v.text) {
				err = v.from.errorf("-config: the name has a character that can't be shown")
			}
			c.configFile = v
		case "f", "log-interval":
			if v, err = take(); err == nil {
				err = c.set(map[string]string{"f": "fec"}[name], name, v)
			}
		case "o":
			if v, err = take(); err == nil {
				key, text, ok := strings.Cut(v.text, "=")
				if !ok {
					err = v.from.errorf("-o: want KEY=VALUE")
				} else {
					err = c.set(strings.TrimSpace(key), "", value{strings.TrimSpace(text), v.from})
				}
			}
		case "debug":
			if v, err = take(); err == nil {
				err = c.setDebug(v)
			}
		default:
			if o, ok := oldOptions[name]; ok {
				old = append(old, at.errorf("-%s is not an option any more: %s", name, o.now))
				if o.value && !attached {
					i++
				}
				continue
			}
			if keyNamed(name) != nil {
				return nil, at.errorf("-%s is not an option: use -o %s=VALUE", name, name)
			}
			err = at.errorf("unknown option")
		}
		// All old options are reported at once: a command line to convert has many.
		if err != nil && old == nil {
			return nil, err
		}
	}
	if old != nil {
		return nil, errors.Join(old...)
	}
	switch {
	case len(ends) > 2:
		return nil, ends[2].from.errorf("only two arguments are expected, LOCAL and WIRE")
	case len(ends) < 2:
		return nil, &inputError{"", fmt.Sprintf("want two arguments, LOCAL and WIRE, not %d\n%s", len(ends), usageLine)}
	}
	c.local, c.wire = ends[0], ends[1]
	return c, nil
}

// set takes a key from the command line; the last one counts. key "": as the option is called.
func (c *command) set(key, option string, v value) error {
	if key == "" {
		key = option
	}
	k := keyNamed(key)
	if k == nil {
		return unknownKey(key, v.from, false)
	}
	if err := checkText(k, v); err != nil {
		return err
	}
	if k.literal(v.text) {
		return v.errorf(key, "a secret on the command line can be seen by everyone (ps): use %s=file:PATH, or the config file", key)
	}
	c.keys[key] = v
	return nil
}

func (c *command) setDebug(v value) error {
	for _, item := range strings.Split(v.text, ",") {
		name, text, has := strings.Cut(item, "=")
		i := slices.IndexFunc(debugHelp, func(d struct{ name, value, help string }) bool { return d.name == name })
		switch {
		case i < 0:
			return v.from.errorf("-debug: unknown switch")
		case debugHelp[i].value == "" && has:
			return v.from.errorf("-debug %s takes no value", name)
		case debugHelp[i].value != "" && text == "":
			return v.from.errorf("-debug %s: want %s=%s", name, name, debugHelp[i].value)
		}
		c.debug[name] = value{text, v.from}
	}
	return nil
}

// unknownKey is the error for a name that isn't a key. It names only what fecfwd knows.
func unknownKey(name string, at source, file bool) error {
	bare := strings.TrimLeft(strings.ToLower(name), "-")
	if where, ok := notInFile[bare]; ok {
		if file {
			return at.errorf("not a key of the config file: %s", where)
		}
		return at.errorf("not a key: %s", where)
	}
	if o, ok := oldOptions[bare]; ok {
		return at.errorf("%s is not a key: %s", bare, o.now)
	}
	return at.errorf("unknown key")
}

// checkText refuses what no value can be.
func checkText(k *key, v value) error {
	switch {
	case v.text == "":
		return v.errorf(k.name, "the value is empty")
	case !printable(v.text):
		return v.errorf(k.name, "the value has a character that can't be shown")
	case !k.secret && k.name != "peer-key" && looksLikeKey(v.text):
		return v.errorf(k.name, "the value looks like a key")
	}
	return nil
}

// printable: v can be shown on one line of the log.
func printable(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) && r != '\t' })
}

const maxConfigFile = 256 << 10

// readConfig reads a config file. Its name is in errors only from the point where it was read:
// before that, it could be a misplaced key.
func readConfig(file value) (map[string]value, error) {
	b, err := readSmall(file.text, maxConfigFile)
	if err != nil {
		return nil, file.from.errorf("-config: %s", fileProblem(err))
	}
	return parseConfig(file.text, b)
}

// parseConfig reads the text of the config file called name.
func parseConfig(name string, b []byte) (map[string]value, error) {
	keys := map[string]value{}
	text := strings.TrimPrefix(string(b), "\ufeff")
	for i, full := range strings.Split(text, "\n") {
		at := source{file: name, line: i + 1}
		line := uncomment(full)
		commented := len(line) < len(full)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, at.errorf("want KEY = VALUE")
		}
		key = strings.TrimSpace(key)
		v := value{strings.TrimSpace(val), at}
		k := keyNamed(key)
		if k == nil {
			return nil, unknownKey(key, at, true)
		}
		if first, dup := keys[key]; dup {
			return nil, at.errorf("%s is already set in line %d", key, first.from.line)
		}
		if err := checkText(k, v); err != nil {
			return nil, err
		}
		if commented && key == "obfs" && k.literal(v.text) {
			// It may be a key with " #" in it, cut short: the other end would have another one.
			return nil, v.errorf(key, "a key can't have a comment behind it; if the # is part of the key, use file:PATH")
		}
		keys[key] = v
	}
	return keys, nil
}

// uncomment cuts a comment off: from a # at the start of the line or after a space.
func uncomment(line string) string {
	for i := range len(line) {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

var errTooLarge = errors.New("too large")

// readSmall reads a file of at most limit bytes.
func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errTooLarge
	}
	return b, err
}

// fileProblem says what is wrong with a file, without its name.
func fileProblem(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "no permission to read the file"
	case errors.Is(err, errTooLarge):
		return "the file is too large"
	}
	return "the file can't be read"
}

// help is the text for -h.
func help() string {
	var b strings.Builder
	fmt.Fprintf(&b, `%s

LOCAL  udp:HOST:PORT, the local program's side: where a client listens for it, where a server sends
       to it; or tun:DEVICE
WIRE   HOST:PORT, the server; with -s [HOST]:PORT, the address to listen on. A client also takes
       file:PATH, a file with one line HOST:PORT

Options:
`, usageLine)
	for _, o := range optionHelp {
		fmt.Fprintf(&b, "  %-24s %s\n", o.name, o.help)
	}
	fmt.Fprintf(&b, "\nKeys, for the config file and -o. The command line comes before the file:\n")
	for i := range configKeys {
		k := &configKeys[i]
		fmt.Fprintf(&b, "  %-15s %s. Default: %s\n", k.name, k.help, k.def)
	}
	fmt.Fprintf(&b, "\nDebug switches:\n")
	for _, d := range debugHelp {
		n := d.name
		if d.value != "" {
			n += "=" + d.value
		}
		fmt.Fprintf(&b, "  %-15s %s\n", n, d.help)
	}
	return b.String()
}
