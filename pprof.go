//go:build pprof

// Built only with -tags pprof: net/http more than doubles the binary.
package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"
)

func init() {
	startDebug = func(addr string) {
		if addr != "" {
			go func() { log.Print(http.ListenAndServe(addr, nil)) }()
		}
	}
}
