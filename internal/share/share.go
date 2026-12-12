// Package share makes the copy of a result that can be given to someone else:
// without the node's address and name, this host's public address, or the
// addresses and paths that error texts carry.
package share

import (
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Removed stands for a text parameter of a kind this package does not know to
// be harmless.
const Removed = "<removed>"

// Text parameters that hold one of a fixed set of words or numbers, and those
// that hold free text: an operating system's or a node's own words.
var (
	safeText = map[string]bool{"phase": true, "direction": true, "why": true, "family": true, "codes": true,
		"ports": true, "reason": true, "reasons": true, "cc": true, "method": true, "quic_go": true,
		"tool": true, "tool_version": true, "bucket": true, "node_tcp": true,
		"natpmp": true, "pcp": true, "upnp": true, "external_vs_node": true}
	freeText = map[string]bool{"error": true, "last_error": true, "message": true}
)

var (
	mac      = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	ipv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	ipv6     = regexp.MustCompile(`\[?(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f.:]*(?:%[0-9A-Za-z._-]+)?\]?(?::\d{1,5})?`)
	homeUnix = regexp.MustCompile(`(/Users/|/home/)[^/\s:]+`)
	homeWin  = regexp.MustCompile(`(?i)([a-z]:\\Users\\)[^\\\s:]+`)
)

// Redact returns a copy of run fit to give away, each field treated as its share
// tag in package result says, and marked Shared. run itself is not changed.
func Redact(run result.Run) (result.Run, error) {
	data, err := json.Marshal(run)
	if err != nil {
		return result.Run{}, err
	}
	var out result.Run
	if err := json.Unmarshal(data, &out); err != nil {
		return result.Run{}, err
	}
	r := &redactor{nodes: map[string]string{}, labels: map[string]string{}}
	r.walk(reflect.ValueOf(&out).Elem(), r.learn)
	sort.Slice(r.known, func(i, j int) bool { return len(r.known[i][0]) > len(r.known[j][0]) })
	r.walk(reflect.ValueOf(&out).Elem(), r.redact)
	for _, check := range out.Checks {
		for _, e := range check.Events {
			if e.Kind == "address" || e.Kind == "route" {
				delete(e.Params, "from")
				delete(e.Params, "to")
			}
		}
	}
	out.Shared = true
	return out, nil
}

type redactor struct {
	nodes, labels map[string]string // a node's address, its name: the placeholder for it
	known         [][2]string       // text to replace wherever it appears, and with what
}

// walk calls visit on every tagged field under v, descending through structs,
// pointers and slices.
func (r *redactor) walk(v reflect.Value, visit func(class string, f reflect.Value)) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			r.walk(v.Elem(), visit)
		}
	case reflect.Slice:
		for i := range v.Len() {
			r.walk(v.Index(i), visit)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if class := v.Type().Field(i).Tag.Get("share"); class != "" {
				visit(class, v.Field(i))
			} else {
				r.walk(v.Field(i), visit)
			}
		}
	}
}

// learn collects what must not survive anywhere: each node's address and host,
// and this host's address as the node saw it.
func (r *redactor) learn(class string, f reflect.Value) {
	if f.Kind() != reflect.String || f.String() == "" {
		return
	}
	s := f.String()
	switch class {
	case "node":
		host := hostOf(s)
		if _, seen := r.nodes[host]; !seen {
			r.nodes[host] = fmt.Sprintf("node-%d", len(r.nodes)+1)
		}
		r.know(s, r.nodes[host])
	case "label":
		if _, seen := r.labels[s]; !seen {
			r.labels[s] = fmt.Sprintf("node-%d", len(r.labels)+1)
		}
	case "drop":
		r.know(s, "<this-host>")
	}
}

// know marks an address, and its host alone, for replacement by with.
func (r *redactor) know(addr, with string) {
	for _, s := range []string{addr, hostOf(addr)} {
		if s != "" && !slices.Contains(r.known, [2]string{s, with}) {
			r.known = append(r.known, [2]string{s, with})
		}
	}
}

// hostOf is an address without its port: a node is reached on several.
func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (r *redactor) redact(class string, f reflect.Value) {
	switch class {
	case "drop":
		f.SetZero()
	case "node":
		if s := f.String(); s != "" {
			f.SetString(r.nodes[hostOf(s)])
		}
	case "label":
		if s := f.String(); s != "" {
			f.SetString(r.labels[s])
		}
	case "params":
		if m, ok := f.Interface().(map[string]any); ok {
			for k, v := range m {
				m[k] = r.param(k, v)
			}
		}
	}
}

// param is a parameter fit to share: numbers and the words of a known set stay,
// an address becomes its node's placeholder, free text is scrubbed, and text of
// any other kind is removed, since nothing says it is harmless.
func (r *redactor) param(key string, v any) any {
	switch x := v.(type) {
	case string:
		switch {
		case key == "addr":
			if p, ok := r.nodes[hostOf(x)]; ok {
				return p
			}
			return "<addr>"
		case safeText[key] || strings.HasSuffix(key, "_class"):
			return x
		case freeText[key]:
			return r.scrub(x)
		}
		return Removed
	case []any:
		for i := range x {
			x[i] = r.param(key, x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = r.param(k, x[k])
		}
	}
	return v
}

// scrub takes out of free text what the run's nodes and this host are known by,
// then anything shaped like an address, and the user's name in a home path.
func (r *redactor) scrub(s string) string {
	for _, k := range r.known {
		s = strings.ReplaceAll(s, k[0], k[1])
	}
	s = mac.ReplaceAllString(s, "<mac>")
	s = ipv4.ReplaceAllString(s, "<addr>")
	s = ipv6.ReplaceAllString(s, "<addr>")
	s = homeUnix.ReplaceAllString(s, "${1}<user>")
	return homeWin.ReplaceAllString(s, "${1}<user>")
}
