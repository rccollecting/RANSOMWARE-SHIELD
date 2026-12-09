//go:build !windows

// Command shield-watchdog solo existe para Windows.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "shield-watchdog solo corre en Windows: compilá con GOOS=windows")
	os.Exit(1)
}
