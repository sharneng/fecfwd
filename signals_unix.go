//go:build unix

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
)

// signals keeps SIGHUP and SIGUSR1 from ending the process, which they do by default. It returns
// the SIGHUPs, for the reload: at most one waits. SIGUSR1 is for the move to another address
// (issue #81).
func signals() <-chan os.Signal {
	hup, usr := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	signal.Notify(usr, syscall.SIGUSR1)
	go func() {
		for range usr {
			log.Print("SIGUSR1: moving to another address is not supported yet; restart fecfwd instead")
		}
	}()
	return hup
}
