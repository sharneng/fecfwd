//go:build !linux

package main

import (
	"errors"
	"golang.org/x/net/ipv4"
)

func openTun(string) (*tunDevice, error)                 { return nil, errors.New("-tun requires Linux") }
func (*tunDevice) readBatch([]ipv4.Message) (int, error) { return 0, errors.New("-tun requires Linux") }
