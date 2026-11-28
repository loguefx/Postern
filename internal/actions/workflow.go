// Package actions runs CI workflows for Postern's repositories, reading the
// same .github/workflows/*.yml files GitHub Actions uses.
//
// Supported: on push / pull_request (with branch filters) / workflow_dispatch,
// env, jobs with needs, runs-on, container, strategy.matrix (lists),
// timeout-minutes, if, and steps with run, shell, working-directory, env,
// continue-on-error. actions/checkout is built in; actions/setup-go, -node,
// -python and -java pick a matching container image. Other marketplace
// actions are skipped with a note.
package actions

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Workflow struct {
	Path     string
	Name     string
	Push     *Filter // nil = not triggered by pushes
	PR       *Filter // nil = not triggered by pull requests
	Dispatch bool    // can be started by hand
	Env      map[string]string
	Jobs     []Job // in file order
}

type Filter struct {
	Branches, Ignore []string
}

type Job struct {
	Key        string
	Name       string
	Needs      []string
	RunsOn     string
	Container  string
	Env        map[string]string
	If         string
	Timeout    int // minutes
	Matrix     []map[string]string
	MatrixKeys []string
	Steps      []Step
}

type Step struct {
	Name, Run, Uses, If, Dir, Shell string
	With, Env                       map[string]string
	ContinueOnError                 bool
}

// ---- parsing ----

type rawWorkflow struct {
	Name string               `yaml:"name"`
	On   yaml.Node            `yaml:"on"`
	Env  map[string]yaml.Node `yaml:"env"`
	Jobs yaml.Node            `yaml:"jobs"`
}

type rawJob struct {
	Name      string               `yaml:"name"`
	Needs     yaml.Node            `yaml:"needs"`
	RunsOn    yaml.Node            `yaml:"runs-on"`
	Container yaml.Node            `yaml:"container"`
	Env       map[string]yaml.Node `yaml:"env"`
	If        yaml.Node            `yaml:"if"`
	Timeout   int                  `yaml:"timeout-minutes"`
	Strategy  struct {
		Matrix map[string]yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []rawStep `yaml:"steps"`
}

type rawStep struct {
	Name            string               `yaml:"name"`
	Run             string               `yaml:"run"`
	Uses            string               `yaml:"uses"`
	If              yaml.Node            `yaml:"if"`
	Dir             string               `yaml:"working-directory"`
	Shell           string               `yaml:"shell"`
	With            map[string]yaml.Node `yaml:"with"`
	Env             map[string]yaml.Node `yaml:"env"`
	ContinueOnError bool                 `yaml:"continue-on-error"`
}

func scalars(m map[string]yaml.Node) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v.Value
	}
	return out
}

// list reads "x" or ["x", "y"].
func list(n yaml.Node) []string {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "" {
			return []string{n.Value}
		}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
		return out
	}
	return nil
}

// Parse reads one workflow file.
func Parse(p string, src []byte) (*Workflow, error) {
	var raw rawWorkflow
	if err := yaml.Unmarshal(src, &raw); err != nil {
		return nil, fmt.Errorf("%s isn't valid YAML: %v", p, err)
	}
	w := &Workflow{Path: p, Name: raw.Name, Env: scalars(raw.Env)}
	if w.Name == "" {
		w.Name = strings.TrimSuffix(strings.TrimSuffix(path.Base(p), ".yml"), ".yaml")
	}
	// on: push | [push, pull_request] | {push: {branches: [...]}}
	on := raw.On
	switch on.Kind {
	case yaml.ScalarNode, yaml.SequenceNode:
		for _, ev := range list(on) {
			w.setTrigger(ev, nil)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(on.Content); i += 2 {
			var f struct {
				Branches       []string `yaml:"branches"`
				BranchesIgnore []string `yaml:"branches-ignore"`
			}
			on.Content[i+1].Decode(&f)
			w.setTrigger(on.Content[i].Value, &Filter{Branches: f.Branches, Ignore: f.BranchesIgnore})
		}
	default:
		return nil, fmt.Errorf("%s has no \"on:\" section, so nothing starts it", p)
	}
	if raw.Jobs.Kind != yaml.MappingNode || len(raw.Jobs.Content) == 0 {
		return nil, fmt.Errorf("%s has no jobs", p)
	}
	for i := 0; i+1 < len(raw.Jobs.Content); i += 2 {
		key := raw.Jobs.Content[i].Value
		var rj rawJob
		if err := raw.Jobs.Content[i+1].Decode(&rj); err != nil {
			return nil, fmt.Errorf("%s: job %s: %v", p, key, err)
		}
		j := Job{Key: key, Name: rj.Name, Needs: list(rj.Needs), Env: scalars(rj.Env), If: rj.If.Value, Timeout: rj.Timeout}
		if j.Name == "" {
			j.Name = key
		}
		if r := list(rj.RunsOn); len(r) > 0 {
			j.RunsOn = r[0]
		}
		switch rj.Container.Kind {
		case yaml.ScalarNode:
			j.Container = rj.Container.Value
		case yaml.MappingNode:
			var c struct {
				Image string `yaml:"image"`
			}
			rj.Container.Decode(&c)
			j.Container = c.Image
		}
		for k, v := range rj.Strategy.Matrix {
			if k == "include" || k == "exclude" || v.Kind != yaml.SequenceNode {
				continue
			}
			j.MatrixKeys = append(j.MatrixKeys, k)
		}
		sort.Strings(j.MatrixKeys)
		j.Matrix = []map[string]string{{}}
		for _, k := range j.MatrixKeys {
			var next []map[string]string
			for _, combo := range j.Matrix {
				for _, v := range list(rj.Strategy.Matrix[k]) {
					c := map[string]string{k: v}
					for kk, vv := range combo {
						c[kk] = vv
					}
					next = append(next, c)
				}
			}
			j.Matrix = next
		}
		if len(rj.Steps) == 0 {
			return nil, fmt.Errorf("%s: job %s has no steps", p, key)
		}
		for n, rs := range rj.Steps {
			st := Step{Name: rs.Name, Run: rs.Run, Uses: rs.Uses, If: rs.If.Value, Dir: rs.Dir, Shell: rs.Shell,
				With: scalars(rs.With), Env: scalars(rs.Env), ContinueOnError: rs.ContinueOnError}
			if st.Run == "" && st.Uses == "" {
				return nil, fmt.Errorf("%s: job %s, step %d needs run: or uses:", p, key, n+1)
			}
			if st.Name == "" {
				if st.Uses != "" {
					st.Name = "Run " + st.Uses
				} else {
					first, _, _ := strings.Cut(strings.TrimSpace(st.Run), "\n")
					st.Name = "Run " + first
				}
			}
			j.Steps = append(j.Steps, st)
		}
		w.Jobs = append(w.Jobs, j)
	}
	for _, j := range w.Jobs {
		for _, n := range j.Needs {
			if w.job(n) == nil {
				return nil, fmt.Errorf("%s: job %s needs %q, which isn't a job in this file", p, j.Key, n)
			}
		}
	}
	return w, nil
}

func (w *Workflow) setTrigger(ev string, f *Filter) {
	if f == nil {
		f = &Filter{}
	}
	switch ev {
	case "push":
		w.Push = f
	case "pull_request", "pull_request_target":
		w.PR = f
	case "workflow_dispatch":
		w.Dispatch = true
	}
}

func (w *Workflow) job(key string) *Job {
	for i := range w.Jobs {
		if w.Jobs[i].Key == key {
			return &w.Jobs[i]
		}
	}
	return nil
}

// Matches says whether an event starts this workflow. For pull requests,
// branch is the base branch (as on GitHub).
func (w *Workflow) Matches(event, branch string) bool {
	var f *Filter
	switch event {
	case "push":
		f = w.Push
	case "pull_request":
		f = w.PR
	case "workflow_dispatch":
		return w.Dispatch
	}
	if f == nil {
		return false
	}
	for _, g := range f.Ignore {
		if globMatch(g, branch) {
			return false
		}
	}
	if len(f.Branches) == 0 {
		return true
	}
	for _, g := range f.Branches {
		if globMatch(g, branch) {
			return true
		}
	}
	return false
}

func globMatch(glob, s string) bool {
	var re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; {
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			re.WriteString(".*")
			i++
		case c == '*':
			re.WriteString("[^/]*")
		case c == '?':
			re.WriteString(".")
		default:
			re.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	re.WriteString("$")
	ok, _ := regexp.MatchString(re.String(), s)
	return ok
}

// ---- images ----

// ImageFor picks the container a job runs in: its container:, else an image
// matching a setup-* action, else one matching runs-on.
func ImageFor(j Job, matrix map[string]string, x *Expander) (image, note string) {
	if j.Container != "" {
		return x.Expand(j.Container), ""
	}
	for _, st := range j.Steps {
		name, _, _ := strings.Cut(st.Uses, "@")
		ver := func(key, def string) string {
			v := strings.TrimSpace(x.Expand(st.With[key]))
			v = strings.TrimLeft(v, "^~>=v ")
			v = strings.TrimSuffix(strings.TrimSuffix(v, ".x"), ".*")
			if v == "" || v == "stable" || v == "latest" || v == "lts/*" || st.With[key+"-file"] != "" {
				return def
			}
			return v
		}
		switch name {
		case "actions/setup-go":
			return "golang:" + ver("go-version", "latest"), "uses the golang image for " + st.Uses
		case "actions/setup-node":
			return "node:" + ver("node-version", "lts"), "uses the node image for " + st.Uses
		case "actions/setup-python":
			return "python:" + ver("python-version", "3"), "uses the python image for " + st.Uses
		case "actions/setup-java":
			return "eclipse-temurin:" + ver("java-version", "21"), "uses the eclipse-temurin image for " + st.Uses
		}
	}
	ro := x.Expand(j.RunsOn)
	switch {
	case strings.HasPrefix(ro, "ubuntu-") && ro != "ubuntu-latest":
		return "ubuntu:" + strings.TrimPrefix(ro, "ubuntu-"), ""
	case strings.HasPrefix(ro, "debian"), strings.HasPrefix(ro, "alpine"), strings.Contains(ro, ":"):
		return ro, "" // runs-on: alpine:3.20 works too
	}
	return "ubuntu:24.04", ""
}

// BuiltinStep explains how Postern handles a "uses:" step: done (nothing to
// run), or skipped with a reason.
func BuiltinStep(uses string) (handled bool, note string) {
	name, _, _ := strings.Cut(uses, "@")
	switch name {
	case "actions/checkout":
		return true, "The repository is already checked out in the workspace."
	case "actions/setup-go", "actions/setup-node", "actions/setup-python", "actions/setup-java":
		return true, "Handled by picking a matching container image."
	}
	return false, "Postern can't run marketplace actions (" + uses + "). Replace it with a run: step."
}

// ---- expressions ----

// Expander fills in ${{ ... }} expressions from the run's context.
type Expander struct {
	Vars map[string]string // "github.sha", "env.FOO", "matrix.go", "secrets.TOKEN", ...
}

var exprRe = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)

func (x *Expander) Expand(s string) string {
	return exprRe.ReplaceAllStringFunc(s, func(m string) string {
		return x.value(exprRe.FindStringSubmatch(m)[1])
	})
}

func (x *Expander) value(e string) string {
	e = strings.TrimSpace(e)
	// a || 'default'
	if l, r, ok := strings.Cut(e, "||"); ok {
		if v := x.value(l); v != "" && v != "false" {
			return v
		}
		return x.value(r)
	}
	if len(e) >= 2 && (e[0] == '\'' && e[len(e)-1] == '\'' || e[0] == '"' && e[len(e)-1] == '"') {
		return e[1 : len(e)-1]
	}
	return x.Vars[e]
}

// If decides a job or step "if:". status is how the job is going so far:
// "success", "failure" or "cancelled".
func (x *Expander) If(cond, status string) bool {
	c := strings.TrimSpace(cond)
	if m := exprRe.FindStringSubmatch(c); m != nil && m[0] == c {
		c = m[1]
	}
	if c == "" {
		return status == "success"
	}
	usesStatus := regexp.MustCompile(`\b(always|failure|cancelled|success)\(\)`).MatchString(c)
	res := x.or(c, status)
	if !usesStatus && status != "success" {
		return false // like GitHub: an if: without a status function also needs success()
	}
	return res
}

func (x *Expander) or(c, status string) bool {
	for _, part := range splitTop(c, "||") {
		if x.and(part, status) {
			return true
		}
	}
	return false
}

func (x *Expander) and(c, status string) bool {
	for _, part := range splitTop(c, "&&") {
		if !x.term(strings.TrimSpace(part), status) {
			return false
		}
	}
	return true
}

func (x *Expander) term(t, status string) bool {
	if strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")") {
		return x.or(t[1:len(t)-1], status)
	}
	if strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "!=") {
		return !x.term(strings.TrimSpace(t[1:]), status)
	}
	switch t {
	case "always()":
		return true
	case "success()":
		return status == "success"
	case "failure()":
		return status == "failure"
	case "cancelled()":
		return status == "cancelled"
	case "true":
		return true
	case "false":
		return false
	}
	for _, op := range []string{"==", "!="} {
		if l, r, ok := strings.Cut(t, op); ok {
			eq := x.value(l) == x.value(r)
			return eq == (op == "==")
		}
	}
	if f := regexp.MustCompile(`^(startsWith|endsWith|contains)\((.+),(.+)\)$`).FindStringSubmatch(t); f != nil {
		a, b := x.value(f[2]), x.value(f[3])
		switch f[1] {
		case "startsWith":
			return strings.HasPrefix(a, b)
		case "endsWith":
			return strings.HasSuffix(a, b)
		default:
			return strings.Contains(a, b)
		}
	}
	v := x.value(t)
	return v != "" && v != "false" && v != "0"
}

// splitTop splits on sep outside parentheses and quotes.
func splitTop(s, sep string) []string {
	var parts []string
	depth, quote, start := 0, byte(0), 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			parts = append(parts, s[start:i])
			i += len(sep) - 1
			start = i + 1
		}
	}
	return append(parts, s[start:])
}
