package report

import "github.com/Lynthar/ConnVerifier/internal/result"

// ListView is the localized content of one saved result's ListLine.
type ListView struct {
	Time   string        `json:"time"`
	Node   string        `json:"node"`
	Counts []StatusCount `json:"counts"`
}

type StatusCount struct {
	Status result.Status `json:"status"`
	Text   string        `json:"text"`
}

// SummaryView holds the localized content of Summary, grouped in reading order.
type SummaryView struct {
	Header      string      `json:"header"`
	Interrupted string      `json:"interrupted,omitempty"`
	Paths       []PathView  `json:"paths"`
	ChecksTitle string      `json:"checks_title"`
	Checks      []CheckLine `json:"checks"`
	NotesTitle  string      `json:"notes_title"`
	Notes       []string    `json:"notes"`
	OpenFlags   string      `json:"open_flags,omitempty"` // the flags that would add the open checks left out; after Notes in text
}

type PathView struct {
	Heading string    `json:"heading"`
	Uses    []UseView `json:"uses"`
}

type UseView struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Conditions []ConditionView `json:"conditions"`
}

type ConditionView struct {
	Scenario string        `json:"scenario,omitempty"` // the first condition is named by the use
	Status   result.Status `json:"status"`
	Verdict  string        `json:"verdict"`
	Why      string        `json:"why,omitempty"` // the quantities that decided it, as in Verdict
	Text     string        `json:"text"`
}

type CheckLine struct {
	Index  int           `json:"index"` // position in both Run.Checks and DetailView.Checks
	ID     string        `json:"id"`
	Family string        `json:"family,omitempty"`
	Status result.Status `json:"status"`
	Name   string        `json:"name"`
	Detail string        `json:"detail,omitempty"`
	Events []string      `json:"events,omitempty"`
	Text   string        `json:"text"`
}

// DetailView holds the localized blocks of Text in the order they appear.
type DetailView struct {
	Interrupted string  `json:"interrupted,omitempty"`
	Host        *Block  `json:"host,omitempty"`
	Uses        *Block  `json:"uses,omitempty"`
	Checks      []Block `json:"checks"`
}

type Block struct {
	Status result.Status `json:"status,omitempty"` // only checks have a status
	Lines  []Line        `json:"lines"`
}

type LineKind string

const (
	Header  LineKind = "header"
	Field   LineKind = "field"
	Section LineKind = "section"
	Item    LineKind = "item"
)

// Line holds one detail line, including its indentation but excluding its newline.
// A Field also carries the label and value used to render it.
type Line struct {
	Kind   LineKind `json:"kind"`
	Indent string   `json:"indent,omitempty"`
	Label  string   `json:"label,omitempty"`
	Value  string   `json:"value,omitempty"`
	Text   string   `json:"text"`
}
