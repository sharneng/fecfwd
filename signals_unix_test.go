//go:build unix

package main

import "syscall"

const testSIGUSR1 = syscall.SIGUSR1
