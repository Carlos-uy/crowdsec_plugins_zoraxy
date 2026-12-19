package appsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func req() Request {
	return Request{IP: "203.0.113.5", Method: "POST", URI: "/a?x=1", Host: "app.example.com", UserAgent: "ua/1", HTTPVersion: 11,
		Header: map[string][]string{"User-Agent": {"ua/1"}, "Cookie": {"s=1"}, "Content-Length": {"99"}, "Connection": {"close"}}}
}

func serve(t *testing.T, h http.HandlerFunc) (*Client, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return New(Settings{URL: srv.URL, APIKey: "test-key", Timeout: 300 * time.Millisecond}), &hits
}

func TestAllowedAndHeaders(t *testing.T) {
	var got http.Header
	var method, path string
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got, method, path = r.Header.Clone(), r.Method, r.URL.Path
		w.Write([]byte(`{"action":"allow"}`))
	})
	r := req()
	// A visitor trying to impersonate another address or key through our own headers.
	r.Header["X-Crowdsec-Appsec-Ip"] = []string{"198.51.100.9"}
	r.Header["x-crowdsec-appsec-api-key"] = []string{"stolen"}
	v := c.Check(context.Background(), r)
	if v.Blocked || v.Failed {
		t.Fatalf("verdict %+v", v)
	}
	if method != "GET" || path != "/" {
		t.Errorf("sent %s %s, want a bodiless GET /", method, path)
	}
	want := map[string]string{
		"X-Crowdsec-Appsec-Ip": "203.0.113.5", "X-Crowdsec-Appsec-Uri": "/a?x=1", "X-Crowdsec-Appsec-Host": "app.example.com",
		"X-Crowdsec-Appsec-Verb": "POST", "X-Crowdsec-Appsec-Api-Key": "test-key", "X-Crowdsec-Appsec-User-Agent": "ua/1",
		"X-Crowdsec-Appsec-Http-Version": "11", "Cookie": "s=1",
	}
	for k, w := range want {
		if got.Get(k) != w {
			t.Errorf("header %s = %q, want %q", k, got.Get(k), w)
		}
	}
	if got.Get("Connection") == "close" || got.Get("Content-Length") == "99" {
		t.Errorf("connection headers were passed on: %v", got)
	}
	if s := c.Status(); s.Checked != 1 || s.Allowed != 1 || s.Blocked != 0 {
		t.Errorf("status %+v", s)
	}
}

func TestBlocked(t *testing.T) {
	for name, tc := range map[string]struct{ body, action string }{
		"ban": {`{"action":"ban","http_status":403}`, "ban"}, "captcha": {`{"action":"captcha"}`, "captcha"},
		"challenge": {`{"action":"challenge"}`, "challenge"}, "unreadable body": {`<html>`, "ban"}, "empty body": {``, "ban"},
	} {
		c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403); w.Write([]byte(tc.body)) })
		v := c.Check(context.Background(), req())
		if !v.Blocked || v.Failed || v.Action != tc.action || v.Scenario() != ScenarioBlocked {
			t.Errorf("%s: %+v", name, v)
		}
		if s := c.Status(); s.Blocked != 1 || s.Failures != 0 {
			t.Errorf("%s: status %+v", name, s)
		}
	}
}

func TestFailuresFollowOnFailure(t *testing.T) {
	for _, code := range []int{401, 500, 502, 404, 302} {
		for _, onFail := range []string{FailAllow, FailBlock} {
			c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Location", "/x"); w.WriteHeader(code) })
			c.s.OnFailure = onFail
			v := c.Check(context.Background(), req())
			if !v.Failed || v.Blocked != (onFail == FailBlock) || v.Scenario() != ScenarioUnavailable {
				t.Errorf("HTTP %d, on failure %s: %+v", code, onFail, v)
			}
			if s := c.Status(); s.Failures != 1 || s.LastError == "" {
				t.Errorf("status %+v", s)
			}
		}
	}
}

func TestTimeout(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(600 * time.Millisecond) })
	start := time.Now()
	v := c.Check(context.Background(), req())
	if !v.Failed || v.Blocked || !strings.Contains(v.Reason, "timeout") {
		t.Fatalf("%+v", v)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the call took %v", time.Since(start))
	}
}

func TestCircuitOpensAfterRepeatedFailuresAndRecovers(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	c, hits := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(500)
		}
	})
	now := time.Now()
	c.now = func() time.Time { return now }
	for i := 0; i < breakerFailures; i++ {
		c.Check(context.Background(), req())
	}
	if hits.Load() != breakerFailures || !c.Status().CircuitOpen {
		t.Fatalf("hits %d, status %+v", hits.Load(), c.Status())
	}
	// While open nothing is sent, and a request is not delayed.
	for i := 0; i < 20; i++ {
		if v := c.Check(context.Background(), req()); !v.Failed || v.Blocked {
			t.Fatalf("%+v", v)
		}
	}
	if hits.Load() != breakerFailures || c.Status().Skipped != 20 {
		t.Fatalf("hits %d, status %+v", hits.Load(), c.Status())
	}
	now = now.Add(breakerPause + time.Second) // pause over, AppSec is back
	fail.Store(false)
	if v := c.Check(context.Background(), req()); v.Failed || v.Blocked {
		t.Fatalf("%+v", v)
	}
	if c.Status().CircuitOpen {
		t.Fatal("the circuit stayed open")
	}
}

func TestTooManyCallsFailFastWithoutOpeningTheCircuit(t *testing.T) {
	release := make(chan struct{})
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { <-release })
	c.s.Timeout, c.http.Timeout = 5*time.Second, 5*time.Second
	c.sem = make(chan struct{}, 1)
	done := make(chan Verdict)
	go func() { done <- c.Check(context.Background(), req()) }()
	for len(c.sem) == 0 {
		time.Sleep(time.Millisecond)
	}
	v := c.Check(context.Background(), req())
	if !v.Failed || !strings.Contains(v.Reason, "too many") || c.Status().CircuitOpen {
		t.Fatalf("%+v", v)
	}
	close(release)
	<-done
}

func TestValidateURL(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:7422", "https://appsec.example.com:7422/"} {
		if ValidateURL(ok) != nil {
			t.Errorf("%s rejected", ok)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:7422", "ftp://x", "http://"} {
		if ValidateURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestStatusHidesCredentials(t *testing.T) {
	c := New(Settings{URL: "http://user:secret@127.0.0.1:7422/?k=v", APIKey: "api-key-value"})
	s := c.Status()
	if strings.Contains(s.URL, "secret") || strings.Contains(s.URL, "k=v") {
		t.Fatalf("url shown as %q", s.URL)
	}
}

func TestRestoreAddsSavedTotals(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"action":"allow"}`)) })
	c.Restore(Counters{Checked: 100, Allowed: 95, Blocked: 5, Failures: 2, Nanos: 2e9, Timed: 100})
	c.Check(context.Background(), req())
	s := c.Status()
	if s.Checked != 101 || s.Allowed != 101-5-2 || s.Blocked != 5 || s.Failures != 2 {
		t.Fatalf("%+v", s)
	}
	if k := c.Counters(); k.Timed != 101 || k.Checked != 101 {
		t.Fatalf("%+v", k)
	}
}

func TestFloorCalibratesWithoutAddingTwice(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"action":"allow"}`)) })
	c.Restore(Counters{Checked: 10, Allowed: 8, Blocked: 2})
	c.Floor(Counters{Checked: 3769, Blocked: 24})
	s := c.Status()
	if s.Checked != 3769 || s.Blocked != 24 || s.Allowed != 3769-24 {
		t.Fatalf("%+v", s)
	}
	c.Floor(Counters{Checked: 3769, Blocked: 24}) // same numbers again (a restart): nothing changes
	if s2 := c.Status(); s2 != s {
		t.Fatalf("calibration added twice: %+v then %+v", s, s2)
	}
	c.Floor(Counters{Checked: 5, Blocked: 1}) // lower numbers never lower the totals
	if s3 := c.Status(); s3 != s {
		t.Fatalf("floor lowered the totals: %+v", s3)
	}
}

func TestFloorBlockedAlsoRaisesChecked(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"action":"allow"}`)) })
	c.Floor(Counters{Blocked: 24})
	if s := c.Status(); s.Blocked != 24 || s.Checked != 24 || s.Allowed != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestAllowedIsDerivedSoTheFiguresAlwaysAddUp(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"action":"allow"}`)) })
	// An older stats.json saved an "allowed" that does not match: it is ignored.
	c.Restore(Counters{Checked: 14891, Allowed: 14891, Blocked: 28, Failures: 3})
	s := c.Status()
	if s.Allowed != 14891-28-3 || s.Checked != s.Allowed+s.Blocked+s.Failures {
		t.Fatalf("%+v", s)
	}
}
