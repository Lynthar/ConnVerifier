//go:build !windows

package main

// ownConsole is a Windows matter: elsewhere a terminal outlives the command.
func ownConsole() bool { return false }
