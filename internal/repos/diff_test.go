package repos

import "testing"

const sample = `diff --git a/hello.go b/hello.go
index 1111111..2222222 100644
--- a/hello.go
+++ b/hello.go
@@ -1,5 +1,6 @@ package main
 package main

-func hello() string { return "hi" }
+func hello() string { return "hello" }
+func bye() string   { return "bye" }

 -- a removed-looking context line
@@ -10,2 +11,1 @@ func x() {
--- this line really was removed and starts with dashes
 }
\ No newline at end of file
diff --git a/my file.txt b/my file.txt
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/my file.txt
@@ -0,0 +1,2 @@
+one
+two
diff --git a/old.txt b/new.txt
similarity index 100%
rename from old.txt
rename to new.txt
diff --git a/logo.png b/logo.png
deleted file mode 100644
index 4444444..0000000
Binary files a/logo.png and /dev/null differ
`

func TestParseDiff(t *testing.T) {
	d := ParseDiff(sample)
	if len(d.Files) != 4 {
		t.Fatalf("files = %d, want 4", len(d.Files))
	}
	f := d.Files[0]
	if f.Path() != "hello.go" || f.Status != "modified" || f.Added != 2 || f.Removed != 2 {
		t.Errorf("hello.go: %+v", f)
	}
	if len(f.Hunks) != 2 {
		t.Fatalf("hunks = %d", len(f.Hunks))
	}
	h := f.Hunks[0]
	if h.Section != "package main" {
		t.Errorf("section = %q", h.Section)
	}
	// line numbers: ctx(1,1) ctx(2,2) del(3,-) add(-,3) add(-,4) ctx(4,5) ctx(5,6)
	want := []Line{{"ctx", 1, 1, "package main"}, {"ctx", 2, 2, ""}, {"del", 3, 0, `func hello() string { return "hi" }`},
		{"add", 0, 3, `func hello() string { return "hello" }`}, {"add", 0, 4, `func bye() string   { return "bye" }`},
		{"ctx", 4, 5, ""}, {"ctx", 5, 6, "-- a removed-looking context line"}}
	if len(h.Lines) != len(want) {
		t.Fatalf("lines = %d, want %d: %+v", len(h.Lines), len(want), h.Lines)
	}
	for i, l := range want {
		if h.Lines[i] != l {
			t.Errorf("line %d = %+v, want %+v", i, h.Lines[i], l)
		}
	}
	h2 := f.Hunks[1]
	if h2.Lines[0].Kind != "del" || h2.Lines[0].Text != "-- this line really was removed and starts with dashes" || h2.Lines[2].Kind != "note" {
		t.Errorf("hunk 2: %+v", h2.Lines)
	}
	if n := d.Files[1]; n.Path() != "my file.txt" || n.Status != "added" || n.Added != 2 || n.Hunks[0].Lines[0].New != 1 {
		t.Errorf("new file: %+v", n)
	}
	if r := d.Files[2]; r.Status != "renamed" || r.OldPath != "old.txt" || r.NewPath != "new.txt" {
		t.Errorf("rename: %+v", r)
	}
	if b := d.Files[3]; !b.Binary || b.Status != "deleted" || b.Path() != "logo.png" {
		t.Errorf("binary: %+v", b)
	}
	if d.Added != 4 || d.Removed != 2 {
		t.Errorf("totals +%d -%d", d.Added, d.Removed)
	}
}

func TestSplitPairsChanges(t *testing.T) {
	h := ParseDiff(sample).Files[0].Hunks[0]
	rows := h.Split()
	// ctx, ctx, (del|add), (nil|add), ctx, ctx
	if len(rows) != 6 {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[2].Left.Kind != "del" || rows[2].Right.Kind != "add" || rows[3].Left != nil || rows[3].Right.Kind != "add" {
		t.Errorf("pairing wrong: %+v %+v", rows[2], rows[3])
	}
}

func TestBars(t *testing.T) {
	for _, c := range []struct {
		a, d int
		want string
	}{{0, 0, "nonenonenonenonenone"}, {10, 0, "addaddaddaddadd"}, {0, 3, "deldeldelnonenone"}, {1, 100, "adddeldeldeldel"}, {5, 5, "addaddadddeldel"}} {
		got := ""
		for _, b := range Bars(c.a, c.d) {
			got += b
		}
		if got != c.want {
			t.Errorf("Bars(%d,%d) = %s, want %s", c.a, c.d, got, c.want)
		}
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{"a/b": "a/b", "/a//b/": "a/b", `a\b`: "a/b", "": ""} {
		if got, ok := CleanPath(in); !ok || got != want {
			t.Errorf("CleanPath(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"..", "../x", "a/../../x", ".git/config", "a/.GIT/x"} {
		if _, ok := CleanPath(bad); ok {
			t.Errorf("CleanPath(%q) should fail", bad)
		}
	}
}
