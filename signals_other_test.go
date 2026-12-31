//go:build !unix

package main

import "syscall"

const testSIGUSR1 = syscall.SIGTERM // no such signal
