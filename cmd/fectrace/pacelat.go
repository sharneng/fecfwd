package main

import (
	"bufio"
	"errors"
	"os"

	"github.com/sharneng/fecfwd/internal/pacelat"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// paceLat analyzes every -pace-obs TX stream in the files (issue #44). With none, it fails.
func paceLat(files []string) error {
	sets, err := tracejoin.Load(files)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	n := 0
	for _, s := range sets {
		if s.Kind() != "tx" {
			continue
		}
		o, err := pacelat.Collect(s)
		if errors.Is(err, pacelat.ErrNoObs) {
			continue
		}
		if err != nil {
			return err
		}
		o.Analyze().Print(w)
		n++
	}
	if n == 0 {
		return pacelat.ErrNoObs
	}
	return nil
}
