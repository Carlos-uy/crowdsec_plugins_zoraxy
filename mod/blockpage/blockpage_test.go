package blockpage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuiltinWhenNoFile(t *testing.T) {
	b := New(t.TempDir(), nil, nil)
	if got := string(b.Get()); got != Builtin {
		t.Error("expected the built-in page")
	}
	if s := b.Status(); s.Source != "built-in" || s.Error != "" {
		t.Errorf("status = %+v", s)
	}
}

func TestDefaultFileIsPickedUpAndReloaded(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, DefaultFile, "<h1>custom {{IP}}</h1>")
	b := New(dir, nil, nil)
	if got := string(b.Get()); got != "<h1>custom {{IP}}</h1>" {
		t.Fatalf("got %q", got)
	}
	if s := b.Status(); s.Source != "file" || s.Origin != "default file" {
		t.Errorf("status = %+v", s)
	}

	p := write(t, dir, DefaultFile, "<h1>v2</h1> longer")
	future := time.Now().Add(time.Hour)
	os.Chtimes(p, future, future)
	b.Invalidate()
	if got := string(b.Get()); got != "<h1>v2</h1> longer" {
		t.Errorf("edit not picked up: %q", got)
	}
}

func TestConfiguredFileAndErrors(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "mine.html", "<p>mine</p>")
	write(t, dir, "empty.html", "")
	write(t, dir, "page.txt", "text")
	cfg := "mine.html"
	b := New(dir, func() string { return cfg }, nil)
	if string(b.Get()) != "<p>mine</p>" || b.Status().Origin != "config" {
		t.Fatal("configured file not used")
	}
	for _, bad := range []string{"missing.html", "empty.html", "page.txt", "."} {
		cfg = bad
		b.Invalidate()
		if string(b.Get()) != Builtin {
			t.Errorf("%q: expected the built-in page", bad)
		}
		if s := b.Status(); s.Source != "built-in" || s.Error == "" {
			t.Errorf("%q: status = %+v, want an error", bad, s)
		}
	}
	// The error must not leak the plugin's directory layout.
	cfg = "missing.html"
	if e := b.Status().Error; strings.Contains(e, dir) {
		t.Errorf("error leaks the path: %s", e)
	}
}

func TestTooBigIsRejected(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, DefaultFile, strings.Repeat("x", maxBytes+1))
	b := New(dir, nil, nil)
	if string(b.Get()) != Builtin || b.Status().Error == "" {
		t.Error("an oversized page was accepted")
	}
}

func TestRender(t *testing.T) {
	when := time.Date(2026, 12, 17, 3, 4, 5, 0, time.FixedZone("x", -3*3600))
	got := string(Render([]byte("{{IP}}|{{HOST}}|{{SCENARIO}}|{{TIME}}|{{IP}}"), Values{
		IP: "203.0.113.5", Host: `<script>alert(1)</script>`, Scenario: "crowdsecurity/ssh-bf", Time: when,
	}))
	want := "203.0.113.5|&lt;script&gt;alert(1)&lt;/script&gt;|crowdsecurity/ssh-bf|2026-12-17 06:04:05 UTC|203.0.113.5"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := string(Render([]byte("{{IP}}/{{SCENARIO}}"), Values{})); got != "-/-" {
		t.Errorf("empty values: %q", got)
	}
	if got := string(Render([]byte("no placeholders"), Values{IP: "1.1.1.1"})); got != "no placeholders" {
		t.Errorf("got %q", got)
	}
	long := strings.Repeat("é", 500)
	if r := string(Render([]byte("{{HOST}}"), Values{Host: long})); len([]rune(r)) != 120 {
		t.Errorf("host not clipped: %d runes", len([]rune(r)))
	}
}

func TestValidURL(t *testing.T) {
	for _, ok := range []string{"https://blocked.example.com/", "http://192.0.2.10:8080/p?a=1", "https://blocked.example.com"} {
		if err := ValidURL(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "blocked.example.com", "/relative", "javascript:alert(1)", "ftp://example.com/", "https:///x", "https://user:pw@example.com/", "https://example.com/#x", "https://example.com/" + strings.Repeat("a", MaxURLLength)} {
		if ValidURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	got, ok := RedirectTarget("https://blocked.example.com/p?lang=es", Values{IP: "203.0.113.7", Host: "a.example.com", Scenario: "crowdsecurity/ssh bf&x=1", Time: at})
	if !ok {
		t.Fatal("not ok")
	}
	want := "https://blocked.example.com/p?host=a.example.com&ip=203.0.113.7&lang=es&scenario=crowdsecurity%2Fssh+bf%26x%3D1&time=2026-12-23T22%3A00%3A00Z"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got, _ := RedirectTarget("https://blocked.example.com/", Values{Time: at}); got != "https://blocked.example.com/?time=2026-12-23T22%3A00%3A00Z" {
		t.Errorf("empty details: %s", got)
	}
	if _, ok := RedirectTarget("javascript:alert(1)", Values{}); ok {
		t.Error("an unsafe URL was accepted")
	}
}

func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		base, host string
		want       bool
	}{
		{"https://blocked.example.com/", "blocked.example.com", true},
		{"https://blocked.example.com/", "BLOCKED.example.com:443", true},
		{"https://blocked.example.com/", "a.example.com", false},
		{"https://[2001:db8::1]/", "[2001:db8::1]:8443", true},
	} {
		if got := SameHost(c.base, c.host); got != c.want {
			t.Errorf("SameHost(%q, %q) = %v", c.base, c.host, got)
		}
	}
}
