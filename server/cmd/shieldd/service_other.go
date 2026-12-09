//go:build !windows

package main

import (
	"errors"
	"io"
)

func runAsServiceIfNeeded([]string) (bool, int) { return false, 0 }

func cmdService(string, []string, io.Writer) error {
	return errors.New("`shieldd service` existe solo en Windows; en Linux usá Docker Compose o systemd")
}
