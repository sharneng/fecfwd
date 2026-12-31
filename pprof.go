//go:build pprof

// Built only with -tags pprof: net/http more than doubles the binary.
package main

import (
	"flag"
	"log"
	"net/http"
	_ "net/http/pprof"
)

func init() {
	debugFlags = func(f *flag.FlagSet, o *plainOptions) {
		f.StringVar(&o.pprof, "pprof", "", "DEBUG: serve net/http/pprof on this address, e.g. 127.0.0.1:6060")
	}
	startDebug = func(addr string) {
		if addr != "" {
			go func() { log.Print(http.ListenAndServe(addr, nil)) }()
		}
	}
}
