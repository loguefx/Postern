package portal

import (
	"html"
	"html/template"
	"net/url"
	"regexp"
	"strings"
)

// markdown renders the common parts of GitHub-flavored Markdown: headings,
// paragraphs, lists (with task boxes), quotes, fenced code, inline code,
// bold, italics, links, bare URLs and #123 references to issues.
//
// It writes every character itself and escapes all text, so nothing typed
// into an issue can add HTML to the page.
type markdown struct {
	issueURL string // e.g. "/code/demo/issues/" — #12 links here; "" = no links
}

func (md markdown) render(src string) template.HTML {
	var b strings.Builder
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var para []string
	flushPara := func() {
		if len(para) > 0 {
			b.WriteString("<p>")
			for i, l := range para {
				if i > 0 {
					b.WriteString("<br>")
				}
				md.inline(&b, l)
			}
			b.WriteString("</p>\n")
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~"):
			flushPara()
			fence := trim[:3]
			lang := strings.TrimSpace(trim[3:])
			b.WriteString(`<pre class="md-code"`)
			if lang != "" {
				b.WriteString(` data-lang="` + html.EscapeString(lang) + `"`)
			}
			b.WriteString("><code>")
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), fence); i++ {
				b.WriteString(html.EscapeString(lines[i]) + "\n")
			}
			b.WriteString("</code></pre>\n")
		case trim == "":
			flushPara()
		case headingRe.MatchString(trim):
			flushPara()
			m := headingRe.FindStringSubmatch(trim)
			lvl := string(rune('0' + len(m[1])))
			b.WriteString("<h" + lvl + ">")
			md.inline(&b, strings.TrimRight(m[2], " #"))
			b.WriteString("</h" + lvl + ">\n")
		case trim == "---" || trim == "***" || trim == "___":
			flushPara()
			b.WriteString("<hr>\n")
		case strings.HasPrefix(trim, ">"):
			flushPara()
			var q []string
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">"); i++ {
				q = append(q, strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(lines[i]), ">"), " "))
			}
			i--
			b.WriteString("<blockquote>")
			b.WriteString(string(md.render(strings.Join(q, "\n"))))
			b.WriteString("</blockquote>\n")
		case listRe.MatchString(line):
			flushPara()
			ordered := orderedRe.MatchString(line)
			tag := "ul"
			if ordered {
				tag = "ol"
			}
			b.WriteString("<" + tag + ">")
			for ; i < len(lines) && listRe.MatchString(lines[i]) && orderedRe.MatchString(lines[i]) == ordered; i++ {
				item := listRe.FindStringSubmatch(lines[i])[2]
				b.WriteString("<li>")
				if m := taskRe.FindStringSubmatch(item); m != nil {
					checked := ""
					if m[1] != " " {
						checked = " checked"
					}
					b.WriteString(`<input type="checkbox" disabled` + checked + `> `)
					item = m[2]
				}
				md.inline(&b, item)
				b.WriteString("</li>")
			}
			i--
			b.WriteString("</" + tag + ">\n")
		default:
			para = append(para, trim)
		}
	}
	flushPara()
	return template.HTML(b.String())
}

var (
	headingRe = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	listRe    = regexp.MustCompile(`^\s{0,3}([-*+]|\d{1,9}[.)])\s+(.*)$`)
	orderedRe = regexp.MustCompile(`^\s{0,3}\d{1,9}[.)]\s`)
	taskRe    = regexp.MustCompile(`^\[([ xX])\]\s+(.*)$`)
	urlRe     = regexp.MustCompile(`^https?://[^\s<>"']+`)
	refRe     = regexp.MustCompile(`^#(\d{1,7})\b`)
	mentionRe = regexp.MustCompile(`^@([a-z0-9][a-z0-9._-]{1,31})`)
)

// safeURL allows web links and links within Postern only.
func safeURL(u string) bool {
	if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") || strings.HasPrefix(u, "#") {
		return true
	}
	p, err := url.Parse(u)
	return err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != ""
}

func (md markdown) inline(b *strings.Builder, s string) {
	for i := 0; i < len(s); {
		rest := s[i:]
		prevWord := i > 0 && isWordByte(s[i-1])
		switch {
		case rest[0] == '\\' && len(rest) > 1 && strings.ContainsRune("\\`*_[]#@", rune(rest[1])):
			b.WriteString(html.EscapeString(rest[1:2]))
			i += 2
			continue
		case rest[0] == '`':
			if j := strings.IndexByte(rest[1:], '`'); j >= 0 {
				b.WriteString("<code>" + html.EscapeString(rest[1:1+j]) + "</code>")
				i += j + 2
				continue
			}
		case strings.HasPrefix(rest, "**") || strings.HasPrefix(rest, "__"):
			if j := strings.Index(rest[2:], rest[:2]); j > 0 {
				b.WriteString("<strong>")
				md.inline(b, rest[2:2+j])
				b.WriteString("</strong>")
				i += j + 4
				continue
			}
		case (rest[0] == '*' || rest[0] == '_') && !prevWord && len(rest) > 2 && rest[1] != ' ':
			if j := strings.IndexByte(rest[1:], rest[0]); j > 0 && rest[j] != ' ' && (1+j+1 >= len(rest) || !isWordByte(rest[1+j+1])) {
				b.WriteString("<em>")
				md.inline(b, rest[1:1+j])
				b.WriteString("</em>")
				i += j + 2
				continue
			}
		case strings.HasPrefix(rest, "~~"):
			if j := strings.Index(rest[2:], "~~"); j > 0 {
				b.WriteString("<del>")
				md.inline(b, rest[2:2+j])
				b.WriteString("</del>")
				i += j + 4
				continue
			}
		case rest[0] == '[':
			if close := strings.Index(rest, "]("); close > 0 {
				if end := strings.IndexByte(rest[close+2:], ')'); end >= 0 {
					text, target := rest[1:close], strings.TrimSpace(rest[close+2:close+2+end])
					if safeURL(target) {
						b.WriteString(`<a href="` + html.EscapeString(target) + `" rel="nofollow noopener">`)
						md.inline(b, text)
						b.WriteString("</a>")
						i += close + 3 + end
						continue
					}
				}
			}
		case (rest[0] == 'h') && !prevWord:
			if m := urlRe.FindString(rest); m != "" {
				m = strings.TrimRight(m, ".,;:!?)")
				b.WriteString(`<a href="` + html.EscapeString(m) + `" rel="nofollow noopener">` + html.EscapeString(m) + "</a>")
				i += len(m)
				continue
			}
		case rest[0] == '#' && !prevWord && md.issueURL != "":
			if m := refRe.FindStringSubmatch(rest); m != nil {
				b.WriteString(`<a class="ref" href="` + md.issueURL + m[1] + `">#` + m[1] + "</a>")
				i += len(m[0])
				continue
			}
		case rest[0] == '@' && !prevWord:
			if m := mentionRe.FindString(rest); m != "" {
				b.WriteString(`<b class="mention">` + html.EscapeString(m) + "</b>")
				i += len(m)
				continue
			}
		}
		b.WriteString(html.EscapeString(rest[:1]))
		i++
	}
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}
