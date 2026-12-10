package ui

import (
	"regexp"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
)

// Every catalog key the page asks for is in both catalogs, including those it
// builds from a value the server sends.
func TestPageTextKeysExist(t *testing.T) {
	keys := map[string]bool{}
	for file, pattern := range map[string]string{
		"static/app.js":     `'(ui\.[a-z0-9_.]*[a-z0-9_])'`,
		"static/index.html": `data-t="(ui\.[a-z0-9_.]+)"`,
	} {
		data, err := files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(pattern).FindAllSubmatch(data, -1) {
			keys[string(m[1])] = true
		}
	}
	for _, command := range []string{"check", "capacity", "ports", "stability"} {
		keys["ui.command."+command] = true
		keys["ui.confirm.title."+command] = true
	}
	for _, command := range []string{"capacity", "ports"} {
		for _, part := range []string{"kicker", "title", "what"} {
			keys["ui."+command+"."+part] = true
		}
	}
	for _, source := range []string{"env", "saved", "session"} {
		keys["ui.node.source."+source] = true
	}
	for _, dir := range []string{"download", "upload"} {
		keys["ui.dir."+dir] = true
	}
	if len(keys) < 100 {
		t.Fatalf("found only %d keys: the patterns no longer match the page", len(keys))
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for key := range keys {
			if !cat.Has(key) {
				t.Errorf("%s lacks %s", lang, key)
			}
		}
	}
}
