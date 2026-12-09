//go:build !windows

// Command shield-agent solo existe para Windows.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "shield-agent solo corre en Windows: compilá con GOOS=windows")
	os.Exit(1)
}
