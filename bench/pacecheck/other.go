//go:build !linux

package main

import "log"

func main() { log.Fatal("pacecheck needs Linux (bench/pace.sh runs it)") }
