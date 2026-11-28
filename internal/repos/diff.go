package repos

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

// Diff is a parsed `git diff`: which files changed and every line that was
// added, removed, or left as it was (context).
type Diff struct {
	Files     []*FileDiff
	Added     int
	Removed   int
	Truncated bool // output was too big; later files are missing
}

type FileDiff struct {
	OldPath, NewPath string
	Status           string // "added", "deleted", "renamed", "modified"
	Binary           bool
	TooBig           bool // too many lines to show; counts are still right
	Hunks            []*Hunk
	Added, Removed   int
}

func (f *FileDiff) Path() string {
	if f.Status == "deleted" {
		return f.OldPath
	}
	return f.NewPath
}

type Hunk struct {
	Header  string // the "@@ -1,4 +1,5 @@ func x()" line
	Section string // the function/heading after the @@, if any
	Lines   []Line
	oldLeft int
	newLeft int
}

type Line struct {
	Kind     string // "add", "del", "ctx", "note"
	Old, New int    // line numbers; 0 when not on that side
	Text     string
}

// Row is one row of the side-by-side view. A nil side is blank.
type Row struct {
	Left, Right *Line
}

// Split pairs removed lines with the added lines that replaced them.
func (h *Hunk) Split() []Row {
	var rows []Row
	var dels, adds []*Line
	flush := func() {
		for i := 0; i < len(dels) || i < len(adds); i++ {
			var r Row
			if i < len(dels) {
				r.Left = dels[i]
			}
			if i < len(adds) {
				r.Right = adds[i]
			}
			rows = append(rows, r)
		}
		dels, adds = dels[:0], adds[:0]
	}
	for i := range h.Lines {
		l := &h.Lines[i]
		switch l.Kind {
		case "del":
			if len(adds) > 0 {
				flush()
			}
			dels = append(dels, l)
		case "add":
			adds = append(adds, l)
		case "note":
			// "\ No newline at end of file" – shown under whichever side it follows
			flush()
			rows = append(rows, Row{Left: l, Right: l})
		default:
			flush()
			rows = append(rows, Row{Left: l, Right: l})
		}
	}
	flush()
	return rows
}

// Bars is a 5-block summary of a change: how much was added vs removed.
func Bars(added, removed int) []string {
	total := added + removed
	out := make([]string, 5)
	if total == 0 {
		for i := range out {
			out[i] = "none"
		}
		return out
	}
	blocks := 5
	if total < 5 {
		blocks = total
	}
	a := (added*blocks + total/2) / total
	if added > 0 && a == 0 {
		a = 1
	}
	if removed > 0 && a == blocks {
		a = blocks - 1
	}
	for i := range out {
		switch {
		case i < a:
			out[i] = "add"
		case i < blocks:
			out[i] = "del"
		default:
			out[i] = "none"
		}
	}
	return out
}

const (
	maxDiffBytes     = 8 << 20
	maxLinesPerFile  = 4000
	WholeFileContext = 100000
)

// Diff compares two commits (base may be "" for "nothing", i.e. a root commit).
// context is how many unchanged lines to show around each change.
func (s *Store) Diff(ctx context.Context, name, base, head string, context int) (*Diff, error) {
	if base == "" {
		base = EmptyTree
	}
	out, truncated, err := s.exec(ctx, gitCmd{repo: name, max: maxDiffBytes},
		"diff", "--no-color", "--no-ext-diff", "--find-renames", "-U"+strconv.Itoa(context), base, head)
	if err != nil {
		return nil, err
	}
	d := ParseDiff(string(out))
	d.Truncated = truncated
	return d, nil
}

var hunkRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$`)

// ParseDiff reads unified diff output from git.
func ParseDiff(out string) *Diff {
	d := &Diff{}
	var f *FileDiff
	var h *Hunk
	var oldN, newN int
	lines := strings.Split(out, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for _, ln := range lines {
		// Inside a hunk, the @@ counts say exactly how many lines belong to it,
		// so a removed line that happens to start with "--" isn't mistaken for a header.
		if h != nil && (h.oldLeft > 0 || h.newLeft > 0 || strings.HasPrefix(ln, `\`)) {
			if ln == "" {
				ln = " " // some tools strip the space on blank context lines
			}
			var l Line
			switch ln[0] {
			case '+':
				l = Line{Kind: "add", New: newN, Text: ln[1:]}
				newN++
				h.newLeft--
				f.Added++
			case '-':
				l = Line{Kind: "del", Old: oldN, Text: ln[1:]}
				oldN++
				h.oldLeft--
				f.Removed++
			case '\\':
				l = Line{Kind: "note", Text: strings.TrimSpace(ln[1:])}
			default:
				l = Line{Kind: "ctx", Old: oldN, New: newN, Text: ln[1:]}
				oldN++
				newN++
				h.oldLeft--
				h.newLeft--
			}
			if !f.TooBig {
				h.Lines = append(h.Lines, l)
			}
			continue
		}
		h = nil
		switch {
		case strings.HasPrefix(ln, "diff --git "):
			f = &FileDiff{Status: "modified"}
			f.OldPath, f.NewPath = splitGitHeader(strings.TrimPrefix(ln, "diff --git "))
			d.Files = append(d.Files, f)
		case f == nil:
			// noise before the first file
		case strings.HasPrefix(ln, "new file mode"):
			f.Status = "added"
		case strings.HasPrefix(ln, "deleted file mode"):
			f.Status = "deleted"
		case strings.HasPrefix(ln, "rename from "):
			f.Status, f.OldPath = "renamed", strings.TrimPrefix(ln, "rename from ")
		case strings.HasPrefix(ln, "rename to "):
			f.Status, f.NewPath = "renamed", strings.TrimPrefix(ln, "rename to ")
		case strings.HasPrefix(ln, "Binary files ") || ln == "GIT binary patch":
			f.Binary = true
		case strings.HasPrefix(ln, "--- "):
			if p := strings.TrimPrefix(ln, "--- "); p != "/dev/null" {
				f.OldPath = strings.TrimPrefix(p, "a/")
			}
		case strings.HasPrefix(ln, "+++ "):
			if p := strings.TrimPrefix(ln, "+++ "); p != "/dev/null" {
				f.NewPath = strings.TrimPrefix(p, "b/")
			}
		case strings.HasPrefix(ln, "@@ "):
			m := hunkRe.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			oldN, _ = strconv.Atoi(m[1])
			newN, _ = strconv.Atoi(m[3])
			h = &Hunk{Header: ln, Section: m[5], oldLeft: count(m[2]), newLeft: count(m[4])}
			// A hunk that starts at line 0 is an empty side (new or deleted file).
			if oldN == 0 {
				oldN = 1
			}
			if newN == 0 {
				newN = 1
			}
			if !f.TooBig {
				f.Hunks = append(f.Hunks, h)
			}
		}
		if f != nil && !f.TooBig && lineCount(f) > maxLinesPerFile {
			f.TooBig, f.Hunks = true, nil
		}
	}
	for _, f := range d.Files {
		if !f.TooBig && lineCount(f) > maxLinesPerFile {
			f.TooBig, f.Hunks = true, nil
		}
		d.Added += f.Added
		d.Removed += f.Removed
	}
	return d
}

func count(s string) int {
	if s == "" {
		return 1
	}
	n, _ := strconv.Atoi(s)
	return n
}

func lineCount(f *FileDiff) int {
	n := 0
	for _, h := range f.Hunks {
		n += len(h.Lines)
	}
	return n
}

// splitGitHeader splits "a/x b/x" (paths may contain spaces).
func splitGitHeader(rest string) (string, string) {
	if n := len(rest); n >= 5 && (n-5)%2 == 0 && strings.HasPrefix(rest, "a/") {
		p := (n - 5) / 2
		if rest[2:2+p] == rest[2+p+3:] && rest[2+p:2+p+3] == " b/" {
			return rest[2 : 2+p], rest[2 : 2+p]
		}
	}
	if i := strings.Index(rest, " b/"); i > 0 {
		return strings.TrimPrefix(rest[:i], "a/"), rest[i+3:]
	}
	return rest, rest
}
