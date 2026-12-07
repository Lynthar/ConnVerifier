package main

import "golang.org/x/sys/windows"

func openBrowser(path string) bool {
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	verb, _ := windows.UTF16PtrFromString("open")
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL) == nil
}
