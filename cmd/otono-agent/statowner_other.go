//go:build !linux

package main

import "os"

// statOwner is only meaningful on Linux; elsewhere (unit tests) ownership is left alone.
func statOwner(os.FileInfo) (int, int, bool) { return 0, 0, false }
