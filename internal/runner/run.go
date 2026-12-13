package runner

import (
	"crypto/rand"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

// NewRunID returns a random ID for a run whose recording starts before it ends.
func NewRunID() string { return rand.Text() }

// NewRun wraps checks in the run envelope with the given tool version and the
// families they ran on. The run ID is random per run, so nothing ties two runs together.
func NewRun(started, ended time.Time, families []string, version string, checks ...result.Check) result.Run {
	return NewRunWithID("", started, ended, families, version, checks...)
}

// NewRunWithID uses the ID assigned at startup, or generates one when id is empty.
func NewRunWithID(id string, started, ended time.Time, families []string, version string, checks ...result.Check) result.Run {
	if id == "" {
		id = NewRunID()
	}
	uses := verdict.Uses(checks)
	_, offset := started.Zone()
	return result.Run{
		Schema: result.Schema,
		Tool: result.Tool{
			Name:    "connverifier",
			Version: version,
			Go:      runtime.Version(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		},
		RunID:      id,
		Started:    started.UTC(),
		Ended:      ended.UTC(),
		UTCOffsetS: &offset,
		ElapsedMs:  ended.Sub(started).Milliseconds(),
		Host:       netenv.Host(checks, families),
		Checks:     checks,
		Uses:       uses,
		Notes:      verdict.Notes(checks, uses),
	}
}

// FailStatuses reads a -fail-on value. Only statuses that judge a completed
// measurement may be named: ERROR already has an exit status of its own.
func FailStatuses(s string) (map[result.Status]bool, error) {
	set := map[result.Status]bool{}
	for _, name := range strings.Split(s, ",") {
		switch st := result.Status(strings.ToUpper(strings.TrimSpace(name))); st {
		case "":
		case result.Warn, result.Fail, result.Invalid:
			set[st] = true
		default:
			return nil, i18n.Errorf("config.runner.fail_on", map[string]any{"value": strconv.Quote(name)})
		}
	}
	return set, nil
}

// ExitCode is run's own status, or 3 when it completed and a check or a use
// under some condition ended in a status of fail.
func ExitCode(run result.Run, fail map[result.Status]bool) int {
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
