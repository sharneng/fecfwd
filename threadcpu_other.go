//go:build !linux && !darwin

package main

const threadCPUOK = false // -pipe-prof shows cpu n/a

func threadCPU() int64 { return 0 }
