package main

import (
	"bufio"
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
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
	"golang.org/x/term"
)

const usage = `usage: connverifier [<command> [flags]]

With no command, in a terminal, it runs check: against the node whose invite
it remembers, or after asking for one.

commands:
  check      measure round trip and loss to the default gateway and the DNS
             resolvers, then round trip, its variation and UDP loss to a node,
             idle and with the path loaded over TCP and over QUIC, and the
             goodput of each load. In a terminal, the default check offers a
             bandwidth test to M-Lab when there is no invite. Use -mlab to
             request it explicitly. Use -cloudflare or -librespeed to test
             bandwidth to either service.
  capacity   hold N long-lived TCP connections against a node and report drops
  ports      probe every TCP and UDP port of a node and report which a probe
             reaches and comes back from
  report     print a saved result again: the latest, or the file named
  share      print a saved result without addresses and names, to give to
             someone else
  forget     forget the invite that was remembered
  serve      run a node that clients measure against
  invite     create, list or revoke the invites a node accepts
  version    print the build version

Run "connverifier <command> -h" for the flags of a command.

Exit status: 0 when the run completed, 1 when a check obtained no valid
measurement or the tool failed, 2 when nothing ran: invalid flags, or a
stress check that was not confirmed. With -fail-on, 3 when the run completed
and a check or a use ended in one of the statuses it names.
`

// atExit runs before the process ends: on Windows it keeps a console window that
// is this process's own open until the user has read it.
var atExit = func() {}

func exit(code int) {
	atExit()
	os.Exit(code)
}

func main() {
	stdin := bufio.NewReader(os.Stdin)
	if ownConsole() {
		atExit = func() {
			if cat, err := i18n.Load(i18n.Detect(os.Getenv, i18n.SystemLanguage)); err == nil {
				fmt.Fprint(os.Stderr, cat.Text("pause.enter", nil))
			}
			stdin.ReadString('\n')
		}
	}
	defer func() { atExit() }()

	// No command, in a terminal: the default check, asking for an invite if none
	// is known. Anywhere else nobody could answer, so it is a usage error.
	bare := len(os.Args) < 2
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	if bare && !(interactive && term.IsTerminal(int(os.Stdout.Fd()))) {
		fmt.Fprint(os.Stderr, usage)
		exit(2)
	}
	cmd, args := "check", []string(nil)
	if !bare {
		cmd, args = os.Args[1], os.Args[2:]
	}
	useSavedInvite()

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
		if bare && os.Getenv(nodeclient.InviteEnv) == "" {
			if invite := askInvite(stdin, os.Stderr, out.cat); invite != "" {
				os.Setenv(nodeclient.InviteEnv, invite)
				rememberInvite(stdin, os.Stderr, out.cat, invite)
			}
		}
		plan, err := cfg.Plan(ctx, interactive)
		invalidIf(err)
		if out.noSave && plan.NeedsSave() {
			invalidIf(errors.New(out.cat.Text("mlab.needs_save", nil)))
		}
		if plan.OffersMLab() && !askMLab(stdin, os.Stderr, out.cat, plan.Notice()) {
			plan.DeclineMLab()
		}
		if plan.Stress() > 0 {
			confirm(stdin, out.cat, interactive, yes, plan.Notice()...)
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
		confirm(stdin, out.cat, interactive, yes, cfg.Notice())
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
			confirm(stdin, out.cat, interactive, yes, plan.Notice())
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
	case "forget":
		var out output
		parse(cmd, args, func(fs *flag.FlagSet) {
			fs.StringVar(&out.lang, "lang", "", "message language: "+strings.Join(i18n.Supported, " or "))
		})
		out.format = "text"
		invalidIf(out.resolve())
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
		exit(2)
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
		exit(2)
	}
}

// output holds the flags that choose how a result is written and whether it is kept.
type output struct {
	format string
	lang   string
	detail bool
	noSave bool
	failOn string
	fail   map[result.Status]bool
	cat    *i18n.Catalog
}

// registerSave adds the flags of the commands that produce a result.
func (o *output) registerSave(fs *flag.FlagSet) {
	fs.BoolVar(&o.noSave, "no-save", false, "do not keep the result among this host's saved results")
	fs.StringVar(&o.failOn, "fail-on", "", "exit with status 3 when a check or a use ends in one of these statuses, comma-separated: WARN, FAIL, INVALID")
}

// failStatuses reads a -fail-on value. Only statuses that judge a completed
// measurement may be named: ERROR already has an exit status of its own.
func failStatuses(s string) (map[result.Status]bool, error) {
	set := map[result.Status]bool{}
	for _, name := range strings.Split(s, ",") {
		switch st := result.Status(strings.ToUpper(strings.TrimSpace(name))); st {
		case "":
		case result.Warn, result.Fail, result.Invalid:
			set[st] = true
		default:
			return nil, fmt.Errorf("-fail-on takes WARN, FAIL and INVALID, got %q", name)
		}
	}
	return set, nil
}

// exitCode is run's own status, or 3 when it completed and a check or a use
// under some condition ended in a status of fail.
func exitCode(run result.Run, fail map[result.Status]bool) int {
	if code := run.ExitCode(); code != 0 {
		return code
	}
	for _, c := range run.Checks {
		if fail[c.Status] {
			return 3
		}
	}
	for _, u := range run.Uses {
		for _, c := range u.Conditions {
			if fail[c.Status] {
				return 3
			}
		}
	}
	return 0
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
	exit(exitCode(run, o.fail))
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
	var err error
	if o.fail, err = failStatuses(o.failOn); err != nil {
		return err
	}
	lang, ok := i18n.Normalize(o.lang)
	if o.lang == "" {
		lang = i18n.Detect(os.Getenv, i18n.SystemLanguage)
	} else if !ok {
		return fmt.Errorf("lang must be %s, got %q", strings.Join(i18n.Supported, " or "), o.lang)
	}
	cat, lerr := i18n.Load(lang)
	if lerr != nil {
		return lerr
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
