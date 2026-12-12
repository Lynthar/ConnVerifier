package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/runner"
)

func catalogFor(lang string) (*i18n.Catalog, error) {
	if lang == "" {
		return i18n.Load(i18n.Detect(os.Getenv, i18n.SystemLanguage))
	}
	tag, ok := i18n.Normalize(lang)
	if !ok {
		return nil, i18n.Errorf("config.cmd.lang", map[string]any{"langs": strings.Join(i18n.Supported, ", "), "value": strconv.Quote(lang)})
	}
	return i18n.Load(tag)
}

func detectedCatalog() *i18n.Catalog {
	cat, err := catalogFor("")
	if err != nil {
		log.Fatal(err)
	}
	return cat
}

func localizeFlags(fs *flag.FlagSet, name string, cat *i18n.Catalog) {
	cmd, _, _ := strings.Cut(name, " ")
	params := map[string]any{
		"checks": runner.CheckNames(), "port_checks": runner.PortCheckNames(), "stability_checks": runner.StabilityCheckNames(),
		"capacity_checks": runner.CapacityCheckNames(),
		"node_env":        nodeclient.InviteEnv, "token_env": webload.CloudflareTokenEnv,
		"langs": strings.Join(i18n.Supported, ", "), "default_lang": i18n.Default,
	}
	fs.VisitAll(func(f *flag.Flag) {
		f.Usage = cat.Text("flag."+cmd+"."+f.Name, params)
	})
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), cat.Text("usage.flags", map[string]any{"command": fs.Name()}))
		fs.PrintDefaults()
	}
}
