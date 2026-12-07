package main

func openBrowser(path string) bool {
	return startOpener("/usr/bin/open", path)
}
