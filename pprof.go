//go:build pprof

// Built only with -tags pprof: net/http more than doubles the binary.
package main

import (
	"flag"
	"log"
	"net/http"
	_ "net/http/pprof"
)

var fPprof = flag.String("pprof", "", "DEBUG: serve net/http/pprof on this address, e.g. 127.0.0.1:6060")

func init() {
	startDebug = func() {
		if *fPprof != "" {
			go func() { log.Print(http.ListenAndServe(*fPprof, nil)) }()
		}
	}
}
