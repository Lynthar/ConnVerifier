package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
	"golang.org/x/term"
)

const usage = `usage: connverifier <command> [flags]

commands:
  check      measure round trip and loss to the default gateway and the DNS
             resolvers, then round trip, its variation and UDP loss to a node,
             idle and with the path loaded over TCP and over QUIC, and the
             goodput of each load
  capacity   hold N long-lived TCP connections against a node and report drops
  ports      probe every TCP and UDP port of a node and report which a probe
             reaches and comes back from
  report     print a saved result again: the latest, or the file named
  share      print a saved result without addresses and names, to give to
             someone else
  serve      run a node that clients measure against
  invite     create, list or revoke the invites a node accepts
  version    print the build version

Run "connverifier <command> -h" for the flags of a command.

Exit status: 0 when the run completed, 1 when a check obtained no valid
measurement or the tool failed, 2 when nothing ran: invalid flags, or a
stress check that was not confirmed.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "check":
		var cfg runner.Config
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "start the load checks without the confirmation prompt (required when stdin is not a terminal)")
		})
		invalidIf(cfg.Validate())
		invalidIf(out.resolve())
		plan, err := cfg.Plan(ctx)
		invalidIf(err)
		if plan.Loads() > 0 {
			confirm(out.cat, plan.Notice(), yes)
		}
		started := time.Now()
		checks, err := runner.Check(ctx, plan, buildVersion())
		if err != nil {
			log.Fatal(err)
		}
		out.deliver(ctx, stop, started, plan.Families(), checks...)
	case "capacity":
		var cfg capacity.Config
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "start without the confirmation prompt (required when stdin is not a terminal)")
		})
		invalidIf(cfg.Validate())
		invalidIf(out.resolve())
		confirm(out.cat, cfg.Notice(), yes)
		started := time.Now()
		check, err := capacity.Run(ctx, cfg, buildVersion())
		if err != nil {
			log.Fatal(err)
		}
		var families []string // empty when the invite names its node by host name
		if f := check.Path.Family; f != "" {
			families = []string{f}
		}
		out.deliver(ctx, stop, started, families, check)
	case "ports":
		var cfg runner.PortsConfig
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "start without the confirmation prompt (required when stdin is not a terminal)")
		})
		invalidIf(cfg.Validate())
		invalidIf(out.resolve())
		plan, err := cfg.Plan(ctx)
		invalidIf(err)
		if plan.Runs() > 0 {
			confirm(out.cat, plan.Notice(), yes)
		}
		started := time.Now()
		checks, err := runner.Ports(ctx, plan, buildVersion(), portsProgress(out.cat))
		if err != nil {
			log.Fatal(err)
		}
		out.deliver(ctx, stop, started, plan.Families(), checks...)
	case "report":
		var out output
		var list bool
		files := parseArgs(cmd, args, 1, func(fs *flag.FlagSet) {
			out.register(fs)
			fs.BoolVar(&list, "list", false, "list the saved results, newest first, instead of printing one")
		})
		invalidIf(out.resolve())
		dir, err := store.Dir()
		if err != nil {
			log.Fatal(err)
		}
		if list {
			listSaved(out.cat, dir)
			return
		}
		if err := out.write(os.Stdout, loadSaved(out.cat, dir, files)); err != nil {
			log.Fatal(err)
		}
	case "share":
		var out output
		var to string
		files := parseArgs(cmd, args, 1, func(fs *flag.FlagSet) {
			out.register(fs)
			fs.StringVar(&to, "o", "", "write the copy to this file instead of stdout")
		})
		invalidIf(out.resolve())
		dir, err := store.Dir()
		if err != nil {
			log.Fatal(err)
		}
		shared, err := share.Redact(loadSaved(out.cat, dir, files))
		if err != nil {
			log.Fatal(err)
		}
		w := os.Stdout
		if to != "" {
			if w, err = os.Create(to); err != nil {
				log.Fatal(err)
			}
		}
		if err := out.write(w, shared); err != nil {
			log.Fatal(err)
		}
		if err := w.Close(); err != nil {
			log.Fatal(err)
		}
	case "serve":
		var cfg node.Config
		parse(cmd, args, cfg.RegisterFlags)
		invalidIf(cfg.Validate())
		if cfg.PrintPortsRules() {
			fmt.Print(cfg.PortsRules())
			return
		}
		if err := node.Serve(ctx, cfg, buildVersion()); err != nil {
			log.Fatal(err)
		}
	case "invite":
		runInvite(args)
	case "version":
		parse(cmd, args, func(*flag.FlagSet) {})
		fmt.Printf("connverifier %s %s %s/%s quic-go %s\n", buildVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH, load.QUICGoVersion())
	case "help", "-h", "-help", "--help":
		fmt.Fprint(os.Stdout, usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

// parse parses one command's flags; flag errors and stray arguments exit with status 2.
func parse(name string, args []string, register func(*flag.FlagSet)) {
	parseArgs(name, args, 0, register)
}

// parseArgs is parse for a command that also takes up to max arguments after its
// flags, which it returns.
func parseArgs(name string, args []string, max int, register func(*flag.FlagSet)) []string {
	fs := flag.NewFlagSet("connverifier "+name, flag.ExitOnError)
	register(fs)
	fs.Parse(args)
	if fs.NArg() > max {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", fs.Arg(max))
		fs.Usage()
		os.Exit(2)
	}
	return fs.Args()
}

// loadSaved reads the result the user named, or the latest one saved in dir. With
// none saved it says so and exits 1.
func loadSaved(cat *i18n.Catalog, dir string, files []string) result.Run {
	var file string
	if len(files) > 0 {
		file = files[0]
	} else {
		var err error
		if file, err = store.Latest(dir); errors.Is(err, store.ErrNone) {
			fmt.Fprintln(os.Stderr, cat.Text("report.none", map[string]any{"dir": dir}))
			os.Exit(1)
		} else if err != nil {
			log.Fatal(err)
		}
	}
	run, err := store.Load(file)
	if err != nil {
		log.Fatalf("%s: %v", file, err)
	}
	return run
}

// listSaved prints the saved results in dir, newest first: file, when the run
// started, its node, and how many checks ended in each status.
func listSaved(cat *i18n.Catalog, dir string) {
	saved, err := store.List(dir)
	if err != nil {
		log.Fatal(err)
	}
	if len(saved) == 0 {
		fmt.Fprintln(os.Stderr, cat.Text("report.none", map[string]any{"dir": dir}))
		return
	}
	for _, path := range saved {
		run, err := store.Load(path)
		if err != nil {
			fmt.Println(cat.Text("report.list.unreadable", map[string]any{"file": path, "error": err}))
			continue
		}
		fmt.Println(report.ListLine(cat, path, run))
	}
}

// confirm runs the stress-check prompt on stderr, keeping stdout for the result,
// and exits 2 unless the user agrees.
func confirm(cat *i18n.Catalog, notice result.Message, yes bool) {
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	err := runner.Confirm(os.Stdin, os.Stderr, interactive, yes, report.Message(cat, notice), cat.Text("confirm.prompt", nil))
	switch {
	case err == nil:
		return
	case errors.Is(err, runner.ErrNeedsYes):
		fmt.Fprintln(os.Stderr, cat.Text("confirm.needs_yes", nil))
	default:
		fmt.Fprintln(os.Stderr, cat.Text("confirm.declined", nil))
	}
	os.Exit(2)
}

// portsProgress writes a line to stderr every 10 seconds of each scan.
func portsProgress(cat *i18n.Catalog) func(string, ports.Progress) {
	var mu sync.Mutex
	last := map[string]time.Time{}
	return func(id string, p ports.Progress) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last[id]) < 10*time.Second {
			return
		}
		last[id] = time.Now()
		paused := ""
		if p.Paused {
			paused = cat.Text("ports.progress.paused", nil)
		}
		fmt.Fprintln(os.Stderr, cat.Text("ports.progress", map[string]any{
			"check": cat.Text("check."+id+".title", nil), "pass": p.Pass, "done": p.Done, "total": p.Total, "reached": p.Reached, "paused": paused,
		}))
	}
}

func invalidIf(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid configuration: %v\n", err)
		os.Exit(2)
	}
}

// output holds the flags that choose how a result is written and whether it is kept.
type output struct {
	format string
	lang   string
	detail bool
	noSave bool
	cat    *i18n.Catalog
}

// registerSave adds the flag of the commands that produce a result.
func (o *output) registerSave(fs *flag.FlagSet) {
	fs.BoolVar(&o.noSave, "no-save", false, "do not keep the result among this host's saved results")
}

// deliver wraps checks into a run, writes it to stdout, keeps it unless told not
// to, and exits with the run's status. stop must be the cancel of ctx's signals.
func (o *output) deliver(ctx context.Context, stop context.CancelFunc, started time.Time, families []string, checks ...result.Check) {
	run := newRun(started, time.Now(), families, checks...)
	run.Interrupted = ctx.Err() != nil
	if err := o.write(os.Stdout, run); err != nil {
		log.Fatal(err)
	}
	o.keep(run)
	stop()
	os.Exit(run.ExitCode())
}

// keep saves run among this host's results and says on stderr where. Failing to
// is said too, and changes nothing else: the result is already on stdout.
func (o *output) keep(run result.Run) {
	if o.noSave {
		return
	}
	dir, err := store.Dir()
	var path string
	if err == nil {
		path, err = store.Save(dir, run)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, o.cat.Text("saved.failed", map[string]any{"error": err}))
		return
	}
	fmt.Fprintln(os.Stderr, o.cat.Text("saved.path", map[string]any{"path": path}))
}

func (o *output) register(fs *flag.FlagSet) {
	fs.StringVar(&o.format, "format", "text", "result format: text or json")
	fs.BoolVar(&o.detail, "detail", false, "with -format text, every metric of every check instead of the summary")
	fs.StringVar(&o.lang, "lang", "", "report language: "+strings.Join(i18n.Supported, " or ")+" (default: from LC_ALL, LC_MESSAGES or LANG, else the macOS or Windows setting, else "+i18n.Default+")")
}

// resolve rejects unknown values rather than ignoring them and loads the catalog.
func (o *output) resolve() error {
	if o.format != "text" && o.format != "json" {
		return fmt.Errorf("format must be text or json, got %q", o.format)
	}
	if o.detail && o.format != "text" {
		return errors.New("-detail applies to -format text: json always holds every metric")
	}
	lang, ok := i18n.Normalize(o.lang)
	if o.lang == "" {
		lang = i18n.Detect(os.Getenv, i18n.SystemLanguage)
	} else if !ok {
		return fmt.Errorf("lang must be %s, got %q", strings.Join(i18n.Supported, " or "), o.lang)
	}
	cat, err := i18n.Load(lang)
	if err != nil {
		return err
	}
	o.cat = cat
	return nil
}

func (o *output) write(w io.Writer, run result.Run) error {
	switch {
	case o.format == "json":
		return report.JSON(w, run)
	case o.detail:
		return report.Text(w, run, o.cat)
	}
	return report.Summary(w, run, o.cat)
}

// newRun wraps checks in the run envelope; families are those they ran on. The run
// ID is random per run, so nothing ties two runs together.
func newRun(started, ended time.Time, families []string, checks ...result.Check) result.Run {
	uses := verdict.Uses(checks)
	return result.Run{
		Schema: result.Schema,
		Tool: result.Tool{
			Name:    "connverifier",
			Version: buildVersion(),
			Go:      runtime.Version(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		},
		RunID:     rand.Text(),
		Started:   started.UTC(),
		Ended:     ended.UTC(),
		ElapsedMs: ended.Sub(started).Milliseconds(),
		Host:      netenv.Host(checks, families),
		Checks:    checks,
		Uses:      uses,
		Notes:     verdict.Notes(checks, uses),
	}
}

func buildVersion() string {
	info, _ := debug.ReadBuildInfo()
	return versionOf(info)
}

// versionOf reports the module version stamped by the go command, falling back
// to the VCS revision for local builds that carry no version.
func versionOf(info *debug.BuildInfo) string {
	if info == nil {
		return "unknown"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var rev, modified string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return "devel"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if modified == "true" {
		rev += "+dirty"
	}
	return "devel-" + rev
}
