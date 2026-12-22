package main

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// packetCSV writes -csv: one row per packet sent. Fields are quoted as encoding/csv quotes
// them, so a trace label with a comma, quote or line break stays one field, and text fields
// that a spreadsheet would read as a formula are made inert (see cellText).
type packetCSV struct{ w *csv.Writer }

var packetCSVHeader = []string{"leg", "direction", "tx_us", "seq", "idx", "parity", "len", "outcome",
	"rx_us", "delay_var_us", "fec_judged", "unrecovered"}

func newPacketCSV(w io.Writer) (*packetCSV, error) {
	c := &packetCSV{w: csv.NewWriter(w)}
	return c, c.w.Write(packetCSVHeader)
}

// formulaStart holds the characters that start a spreadsheet formula, with the full-width and
// small forms that Unicode compatibility normalization (NFKC) turns into them.
const formulaStart = "=+-@" + "\uFF1D\uFF0B\uFF0D\uFF20" + "\uFE66\uFE62\uFE63\uFE6B"

// cellText returns s for a text cell. A spreadsheet may evaluate a value as a formula if it
// starts with a formula character, or does once an import trims or normalizes what comes first,
// so any value whose first character is a formula character (any width), white space, a control
// or format character (tab, CR, LF, NUL, BOM, zero-width space...) or invalid UTF-8 gets a
// leading apostrophe, which spreadsheets show as text. Ordinary labels are unchanged. Numeric
// columns are written as numbers and need none.
func cellText(s string) string {
	if s == "" {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	if strings.ContainsRune(formulaStart, r) || unicode.IsSpace(r) || unicode.IsControl(r) ||
		unicode.Is(unicode.Cf, r) || r == utf8.RuneError && size <= 1 {
		return "'" + s
	}
	return s
}

// write adds r's packets for the leg and direction from its trace header.
func (c *packetCSV) write(leg, dir string, r *tracejoin.Result) error {
	ref := int64(0)
	if len(r.Packets) > 0 {
		ref = r.Packets[0].TX
	}
	leg, dir = cellText(leg), cellText(dir)
	i64 := func(v int64) string { return strconv.FormatInt(v, 10) }
	for _, pk := range r.Packets {
		rx, dv := "", ""
		if pk.RX != 0 {
			rx = i64(pk.RX)
			dv = i64(pk.RX - pk.TX - r.MinDelay - int64(r.DriftPPM*float64(pk.TX-ref)/1e6))
		}
		row := []string{leg, dir, i64(pk.TX), strconv.FormatUint(uint64(pk.Seq), 10), strconv.Itoa(int(pk.Idx)),
			strconv.FormatBool(pk.Parity), strconv.Itoa(int(pk.Len)), cellText(pk.Outcome.String()), rx, dv,
			strconv.FormatBool(pk.Judged), strconv.FormatBool(pk.Unrecovered)}
		if err := c.w.Write(row); err != nil {
			return err
		}
	}
	return nil
}

// flush writes what is buffered and reports any write error.
func (c *packetCSV) flush() error {
	c.w.Flush()
	return c.w.Error()
}
