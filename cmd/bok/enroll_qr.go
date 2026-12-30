//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/skip2/go-qrcode"
	"golang.org/x/term"
)

// showQR prints the text as a QR code, or a message if that is not possible. The file is
// written already, so nothing here is an error.
func showQR(text string) {
	width, height, err := term.GetSize(int(os.Stdout.Fd()))
	limited := err == nil // otherwise the output goes to a file or a pipe
	var modules [][]bool
	// The higher level of error correction is easier to read, but needs more space.
	for _, level := range []qrcode.RecoveryLevel{qrcode.Medium, qrcode.Low} {
		code, err := qrcode.New(text, level)
		if err != nil {
			continue
		}
		modules = code.Bitmap() // with its margin
		if !limited || len(modules) <= width && rowsNeeded(modules) <= height {
			// Without the filter for the output, which would remove the escape sequences.
			// There is nothing else in it except spaces and blocks.
			os.Stdout.WriteString(drawQR(modules))
			return
		}
	}
	if modules == nil {
		fmt.Fprintln(stdout, "The reply is too large for a QR code, use the file.")
		return
	}
	fmt.Fprintf(stdout, "The reply does not fit into a QR code in this window (needs %d x %d), use the file.\n",
		len(modules), rowsNeeded(modules))
}

// rowsNeeded returns the number of lines on the terminal. Each one shows two rows of the QR
// code, and the code of the network follows with its text.
func rowsNeeded(modules [][]bool) int {
	return (len(modules)+1)/2 + 1 + strings.Count(networkCodeText, "\n")
}

func drawQR(modules [][]bool) string {
	// Black on white from the fixed part of the palette, because the first 16 colours
	// depend on the settings of the terminal.
	const colours, reset = "\x1b[38;5;16;48;5;231m", "\x1b[0m\n"
	var b strings.Builder
	for y := 0; y < len(modules); y += 2 {
		b.WriteString(colours)
		for x, upper := range modules[y] {
			lower := y+1 < len(modules) && modules[y+1][x]
			switch {
			case upper && lower:
				b.WriteRune('\u2588')
			case upper:
				b.WriteRune('\u2580')
			case lower:
				b.WriteRune('\u2584')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString(reset)
	}
	return b.String()
}
