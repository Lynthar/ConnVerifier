package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
	"golang.org/x/term"
)

// atExit runs before the process ends: on Windows it keeps a console window that
// is this process's own open until the user has read it.
var atExit = func() {}

func exit(code int) {
	atExit()
	os.Exit(code)
}

func main() {
	stdin := bufio.NewReader(os.Stdin)
	ownsConsole := ownConsole()
	if ownsConsole {
		atExit = func() {
			if cat, err := i18n.Load(i18n.Detect(os.Getenv, i18n.SystemLanguage)); err == nil {
				fmt.Fprint(os.Stderr, cat.Text("pause.enter", nil))
			}
			stdin.ReadString('\n')
		}
	}
	defer func() { atExit() }()

	bare := len(os.Args) < 2
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	args := commandArgs(os.Args[1:], ownsConsole, interactive, term.IsTerminal(int(os.Stdout.Fd())))
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, detectedCatalog().Text("usage.text", nil))
		exit(2)
	}
	cmd, args := args[0], args[1:]
	useSavedInvite()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "ui":
		var lang string
		var noBrowser bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			fs.StringVar(&lang, "lang", "", "")
			fs.BoolVar(&noBrowser, "no-browser", false, "")
		})
		cat, err := catalogFor(lang)
		invalidIf(cat, err)
		if err := serveUI(ctx, cat, noBrowser); err != nil {
			log.Print(err)
			exit(1)
		}
	case "check":
		var cfg runner.Config
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "")
		})
		invalidIf(nil, out.resolve())
		invalidIf(out.cat, cfg.Validate())
		if bare && os.Getenv(nodeclient.InviteEnv) == "" {
			if invite := askInvite(stdin, os.Stderr, out.cat); invite != "" {
				os.Setenv(nodeclient.InviteEnv, invite)
				rememberInvite(stdin, os.Stderr, out.cat, invite)
			}
		}
		plan, err := cfg.Plan(ctx, interactive)
		invalidIf(out.cat, err)
		if out.noSave && plan.NeedsSave() {
			invalidIf(out.cat, i18n.Errorf("mlab.needs_save", nil))
		}
		if plan.OffersMLab() && !askMLab(stdin, os.Stderr, out.cat, plan.Notice()) {
			plan.DeclineMLab()
		}
		if plan.Stress() > 0 {
			confirm(stdin, out.cat, interactive, yes, plan.Notice()...)
		}
		ctx, pw := out.startProgress(ctx)
		started := time.Now()
		checks, err := runner.Check(ctx, plan, buildVersion())
		pw.Close()
		if err != nil {
			log.Fatal(i18n.Text(out.cat, err))
		}
		out.deliver(ctx, stop, started, plan.Families(), checks...)
	case "capacity":
		var cfg runner.CapacityConfig
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "")
		})
		invalidIf(nil, out.resolve())
		invalidIf(out.cat, cfg.Validate())
		plan, err := cfg.Plan(ctx)
		invalidIf(out.cat, err)
		if plan.Steps() > 0 {
			confirm(stdin, out.cat, interactive, yes, plan.Notice()...)
		}
		ctx, pw := out.startProgress(ctx)
		started := time.Now()
		checks, families, err := runner.Capacity(ctx, plan, buildVersion())
		pw.Close()
		if err != nil {
			log.Fatal(i18n.Text(out.cat, err))
		}
		out.deliver(ctx, stop, started, families, checks...)
	case "ports":
		var cfg runner.PortsConfig
		var out output
		var yes bool
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
			fs.BoolVar(&yes, "yes", false, "")
		})
		invalidIf(nil, out.resolve())
		invalidIf(out.cat, cfg.Validate())
		plan, err := cfg.Plan(ctx)
		invalidIf(out.cat, err)
		if plan.Runs() > 0 {
			confirm(stdin, out.cat, interactive, yes, plan.Notice())
		}
		ctx, pw := out.startProgress(ctx)
		started := time.Now()
		checks, err := runner.Ports(ctx, plan, buildVersion())
		pw.Close()
		if err != nil {
			log.Fatal(i18n.Text(out.cat, err))
		}
		out.deliver(ctx, stop, started, plan.Families(), checks...)
	case "stability":
		var cfg runner.StabilityConfig
		var out output
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			out.register(fs)
			out.registerSave(fs)
		})
		invalidIf(nil, out.resolve())
		invalidIf(out.cat, cfg.Validate())
		plan, err := cfg.Plan(ctx)
		invalidIf(out.cat, err)
		fmt.Fprintln(os.Stderr, report.Message(out.cat, plan.Notice()))
		started := time.Now()
		recorder, err := out.beginRecording(started)
		if err != nil {
			log.Fatal(out.cat.Text("stability.recording_failed", map[string]any{"error": err}))
		}
		ctx, pw := out.startProgress(ctx)
		checks, err := runner.Stability(ctx, plan, buildVersion(), recorder)
		pw.Close()
		if err != nil {
			if checks == nil {
				log.Fatal(i18n.Text(out.cat, err))
			}
			fmt.Fprintln(os.Stderr, out.cat.Text("stability.recording_failed", map[string]any{"error": err}))
		}
		out.deliver(ctx, stop, started, plan.Families(), checks...)
	case "report":
		var out output
		var list bool
		files := parseArgs(cmd, args, 1, func(fs *flag.FlagSet) {
			out.register(fs)
			fs.BoolVar(&list, "list", false, "")
		})
		invalidIf(nil, out.resolve())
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
			fs.StringVar(&to, "o", "", "")
		})
		invalidIf(nil, out.resolve())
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
	case "compare":
		var out output
		var cfg compare.Config
		parse(cmd, args, func(fs *flag.FlagSet) {
			cfg.RegisterFlags(fs)
			fs.StringVar(&out.format, "format", "text", "")
			fs.StringVar(&out.lang, "lang", "", "")
		})
		invalidIf(nil, cfg.Validate())
		invalidIf(nil, out.resolve())
		dir, err := store.Dir()
		if err != nil {
			log.Fatal(err)
		}
		v := compare.Build(loadAll(out.cat, dir), cfg.Options(time.Now()))
		if out.format == "json" {
			err = report.CompareJSON(os.Stdout, v)
		} else {
			err = report.Compare(os.Stdout, v, out.cat)
		}
		if err != nil {
			log.Fatal(err)
		}
	case "forget":
		var out output
		parse(cmd, args, func(fs *flag.FlagSet) {
			fs.StringVar(&out.lang, "lang", "", "")
		})
		out.format = "text"
		invalidIf(nil, out.resolve())
		path, err := nodeclient.SavedInvitePath()
		if err != nil {
			log.Fatal(err)
		}
		had, err := nodeclient.ForgetInvite(path)
		if err != nil {
			log.Fatal(err)
		}
		key := "forget.none"
		if had {
			key = "forget.done"
		}
		fmt.Fprintln(os.Stderr, out.cat.Text(key, nil))
	case "serve":
		var cfg node.Config
		parse(cmd, args, cfg.RegisterFlags)
		invalidIf(nil, cfg.Validate())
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
		fmt.Fprint(os.Stdout, detectedCatalog().Text("usage.text", nil))
	default:
		cat := detectedCatalog()
		fmt.Fprintf(os.Stderr, "%s\n\n%s", cat.Text("usage.unknown_command", map[string]any{"command": strconv.Quote(cmd)}), cat.Text("usage.text", nil))
		exit(2)
	}
}

// commandArgs keeps an explicit command. With none, a Windows double click opens
// the UI, and a terminal runs check, asking for an invite if none is known.
// With no terminal to answer the prompt, nil signals a usage error.
func commandArgs(args []string, ownsConsole, stdinTTY, stdoutTTY bool) []string {
	switch {
	case len(args) > 0:
		return args
	case ownsConsole:
		return []string{"ui"}
	case stdinTTY && stdoutTTY:
		return []string{"check"}
	default:
		return nil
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
	cat := detectedCatalog()
	localizeFlags(fs, name, cat)
	fs.Parse(args)
	if fs.NArg() > max {
		fmt.Fprintln(os.Stderr, cat.Text("usage.unexpected_argument", map[string]any{"arg": strconv.Quote(fs.Arg(max))}))
		fs.Usage()
		exit(2)
	}
	return fs.Args()
}

// loadSaved reads the result the user named, or the latest one saved in dir. With
// none saved it says so and exits 1.
func loadSaved(cat *i18n.Catalog, dir string, files []string) result.Run {
	var file string
	if len(files) > 0 {
		file = files[0]
		if base := filepath.Clean(file); filepath.Base(base) == base && filepath.Ext(base) == ".d" {
			if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
				file = filepath.Join(dir, base)
			}
		}
	} else {
		var err error
		if file, err = store.Latest(dir); errors.Is(err, store.ErrNone) {
			fmt.Fprintln(os.Stderr, cat.Text("report.none", map[string]any{"dir": dir}))
			exit(1)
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

// loadAll reads every result saved in dir. One that cannot be read is said on
// stderr and left out: it must not keep the others from being compared.
func loadAll(cat *i18n.Catalog, dir string) []result.Run {
	saved, err := store.List(dir)
	if err != nil {
		log.Fatal(err)
	}
	var runs []result.Run
	for _, path := range saved {
		run, err := store.Load(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, cat.Text("compare.unreadable", map[string]any{"file": path, "error": err.Error()}))
			continue
		}
		runs = append(runs, run)
	}
	return runs
}

// listSaved prints the saved results in dir, newest first: file, when the run
// started, its node, and how many checks ended in each status.
func listSaved(cat *i18n.Catalog, dir string) {
	saved, err := store.List(dir)
	if err != nil {
		log.Fatal(err)
	}
	interrupted, err := store.Interrupted(dir)
	if err != nil {
		log.Fatal(err)
	}
	paths := append(saved, interrupted...)
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, cat.Text("report.none", map[string]any{"dir": dir}))
		return
	}
	slices.Sort(paths)
	for _, path := range slices.Backward(paths) {
		var line string
		var err error
		if filepath.Ext(path) == ".d" {
			var started time.Time
			var events, segments int
			started, events, segments, err = store.InterruptedCounts(path)
			line = report.InterruptedLine(cat, path, started, events, segments)
		} else {
			var run result.Run
			run, err = store.Load(path)
			line = report.ListLine(cat, path, run)
		}
		if err != nil {
			line = cat.Text("report.list.unreadable", map[string]any{"file": path, "error": err})
		}
		fmt.Println(line)
	}
}

func noticeText(cat *i18n.Catalog, notices []result.Message) string {
	var lines []string
	for _, m := range notices {
		lines = append(lines, report.Message(cat, m))
	}
	return strings.Join(lines, "\n")
}

// confirm shows each notice on stderr and exits 2 unless the user agrees.
func confirm(stdin *bufio.Reader, cat *i18n.Catalog, interactive, yes bool, notices ...result.Message) {
	err := runner.Confirm(stdin, os.Stderr, interactive, yes, noticeText(cat, notices), cat.Text("confirm.prompt", nil))
	switch {
	case err == nil:
		return
	case errors.Is(err, runner.ErrNeedsYes):
		fmt.Fprintln(os.Stderr, cat.Text("confirm.needs_yes", nil))
	default:
		fmt.Fprintln(os.Stderr, cat.Text("confirm.declined", nil))
	}
	exit(2)
}

func invalidIf(cat *i18n.Catalog, err error) {
	if err == nil {
		return
	}
	if cat == nil {
		cat = detectedCatalog()
	}
	fmt.Fprintln(os.Stderr, cat.Text("config.invalid", map[string]any{"error": i18n.Text(cat, err)}))
	exit(2)
}

// output holds the flags that choose how a result is written and whether it is kept.
type output struct {
	runID  string
	format string
	lang   string
	detail bool
	noSave bool
	failOn string
	fail   map[result.Status]bool
	cat    *i18n.Catalog
}

func (o *output) beginRecording(started time.Time) (*store.Recorder, error) {
	o.runID = runner.NewRunID()
	if o.noSave {
		return nil, nil
	}
	dir, err := store.Dir()
	if err != nil {
		return nil, err
	}
	return store.Begin(dir, started, o.runID)
}

func (o *output) startProgress(ctx context.Context) (context.Context, *report.Progress) {
	pw := report.NewProgress(os.Stderr, o.cat, term.IsTerminal(int(os.Stderr.Fd())))
	log.SetOutput(pw)
	return progress.With(ctx, pw.Send), pw
}

// registerSave adds the flags of the commands that produce a result.
func (o *output) registerSave(fs *flag.FlagSet) {
	fs.BoolVar(&o.noSave, "no-save", false, "")
	fs.StringVar(&o.failOn, "fail-on", "", "")
}

// deliver wraps checks into a run, writes it to stdout, keeps it unless told not
// to, and exits with the run's status. stop must be the cancel of ctx's signals.
func (o *output) deliver(ctx context.Context, stop context.CancelFunc, started time.Time, families []string, checks ...result.Check) {
	run := runner.NewRunWithID(o.runID, started, time.Now(), families, buildVersion(), checks...)
	run.Interrupted = ctx.Err() != nil
	if err := o.write(os.Stdout, run); err != nil {
		log.Fatal(err)
	}
	o.keep(run)
	stop()
	exit(runner.ExitCode(run, o.fail))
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
	fs.StringVar(&o.format, "format", "text", "")
	fs.BoolVar(&o.detail, "detail", false, "")
	fs.StringVar(&o.lang, "lang", "", "")
}

// resolve rejects unknown values rather than ignoring them and loads the catalog.
func (o *output) resolve() error {
	if o.format != "text" && o.format != "json" {
		return i18n.Errorf("config.cmd.format", map[string]any{"value": strconv.Quote(o.format)})
	}
	if o.detail && o.format != "text" {
		return i18n.Errorf("config.cmd.detail", nil)
	}
	var err error
	if o.fail, err = runner.FailStatuses(o.failOn); err != nil {
		return err
	}
	o.cat, err = catalogFor(o.lang)
	return err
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
