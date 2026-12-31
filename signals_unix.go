//go:build unix

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
)

// ignoreSignals keeps SIGHUP and SIGUSR1 from ending the process, which they do by default. They
// are for the reload (issue #95) and the move to another address (issue #81).
func ignoreSignals() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1)
	go func() {
		for s := range sig {
			if s == syscall.SIGHUP {
				log.Print("SIGHUP: reading the config file again is not supported yet; restart fecfwd instead")
			} else {
				log.Print("SIGUSR1: moving to another address is not supported yet; restart fecfwd instead")
			}
		}
	}()
}
