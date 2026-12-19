//go:build !linux

package main

import "errors"

var segCmsgSpace = 0

func putSegCmsg(b []byte, size int) []byte { return nil }

func gsoProbe() error { return errors.New("Linux only") }
