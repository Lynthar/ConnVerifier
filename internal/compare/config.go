package compare

import (
	"flag"
	"strconv"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
)

// Config holds the compare command's flags.
type Config struct {
	Node   string
	Family string // "4", "6" or empty
	Days   int
}

// RegisterFlags binds the flags; their descriptions come from the catalog.
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.Node, "node", "", "")
	fs.StringVar(&c.Family, "family", "", "")
	fs.IntVar(&c.Days, "days", 0, "")
}

// Validate rejects values the flags do not take.
func (c *Config) Validate() error {
	if c.Family != "" && c.Family != "4" && c.Family != "6" {
		return i18n.Errorf("config.compare.family", map[string]any{"value": strconv.Quote(c.Family)})
	}
	if c.Days < 0 {
		return i18n.Errorf("config.compare.days", map[string]any{"value": c.Days})
	}
	return nil
}

// Options turns the flags into a selection, the days counted back from now.
func (c *Config) Options(now time.Time) Options {
	o := Options{Node: c.Node}
	if c.Family != "" {
		o.Family = "ipv" + c.Family
	}
	if c.Days > 0 {
		o.Since = now.AddDate(0, 0, -c.Days)
	}
	return o
}
