//go:build !unix

package main

import "os"

func signals() <-chan os.Signal { return nil }
