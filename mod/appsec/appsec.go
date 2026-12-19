// Package appsec asks CrowdSec's AppSec component (its WAF) about a request.
//
// It is optional and off by default: while appsec_enabled is false the plugin never creates a
// Client and never makes a request here, so nothing changes compared to a plugin without it.
//
// The protocol is CrowdSec's remediation-component one: the request is described in
// X-Crowdsec-Appsec-* headers and sent to the AppSec listen address; 200 means allow, 403 means a
// rule matched, anything else is a failure of the component.
//
// Limits that come from Zoraxy, not from this package: a dynamic-capture plugin is told the
// method, URL, headers and client address of a request, but never its body, so the request goes to
// AppSec as a bodiless GET and rules that inspect the body cannot match. CrowdSec's "challenge"
// (bot detection) action needs the component to relay a whole response to the browser; it is
// treated as a block.
package appsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// What to do when AppSec cannot answer.
const (
	FailAllow = "allow" // let the request through (default)
	FailBlock = "block" // treat it as blocked
)

// Defaults and limits.
const (
	DefaultURL     = "http://127.0.0.1:7422"
	DefaultTimeout = "500ms"
	MinTimeout     = 50 * time.Millisecond
	MaxTimeout     = 10 * time.Second

	maxInFlight     = 128              // calls at once; more than that fail fast instead of piling up
	breakerFailures = 5                // consecutive failures that open the circuit
	breakerPause    = 15 * time.Second // how long AppSec is left alone once the circuit is open
	maxResponse     = 64 << 10
)

// Names of the verdicts recorded for blocked requests.
const (
	ScenarioBlocked     = "appsec"
	ScenarioUnavailable = "appsec-unavailable"
)

// Settings is what the client needs from the configuration.
type Settings struct {
	URL       string
	APIKey    string
	Timeout   time.Duration
	OnFailure string // FailAllow or FailBlock
}

// ValidateURL accepts an http:// or https:// address with a host.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be an http:// or https:// address, like %s (got %q)", DefaultURL, raw)
	}
	return nil
}

// Request describes the request to inspect.
type Request struct {
	IP          string
	Method      string
	URI         string // path and query, as the visitor sent them
	Host        string
	UserAgent   string
	HTTPVersion int // 10, 11, 20…
	Header      map[string][]string
}

// Verdict is the answer for one request.
type Verdict struct {
	Blocked bool
	Failed  bool   // AppSec could not answer (Blocked is then decided by OnFailure)
	Action  string // "ban", "captcha"… as AppSec said, or "unavailable"
	Reason  string // for failures: what went wrong
}

// Scenario is the name recorded for a blocked request.
func (v Verdict) Scenario() string {
	if v.Failed {
		return ScenarioUnavailable
	}
	return ScenarioBlocked
}

// Status is what the UI shows. It holds no secrets.
type Status struct {
	Enabled     bool      `json:"enabled"`
	URL         string    `json:"url,omitempty"`
	Timeout     string    `json:"timeout,omitempty"`
	OnFailure   string    `json:"onFailure,omitempty"`
	Checked     int64     `json:"checked"`
	Allowed     int64     `json:"allowed"`
	Blocked     int64     `json:"blocked"`
	Failures    int64     `json:"failures"`
	Skipped     int64     `json:"skipped"` // not asked because the circuit was open or too many calls were running
	AvgMillis   float64   `json:"avgMillis"`
	CircuitOpen bool      `json:"circuitOpen"`
	LastError   string    `json:"lastError,omitempty"`
	LastErrorAt time.Time `json:"lastErrorAt,omitempty"`
	LastOKAt    time.Time `json:"lastOkAt,omitempty"`
}

// Client talks to AppSec. It is safe for concurrent use.
type Client struct {
	s    Settings
	http *http.Client
	sem  chan struct{}
	now  func() time.Time

	checked, blocked, failures, skipped atomic.Int64
	nanos, timed                        atomic.Int64

	mu          sync.Mutex
	consecutive int
	openUntil   time.Time
	lastErr     string
	lastErrAt   time.Time
	lastOKAt    time.Time
}

// New creates a client. The settings must have been validated.
func New(s Settings) *Client {
	if s.Timeout <= 0 {
		s.Timeout, _ = time.ParseDuration(DefaultTimeout)
	}
	if s.OnFailure != FailBlock {
		s.OnFailure = FailAllow
	}
	return &Client{
		s: s,
		http: &http.Client{
			Timeout: s.Timeout,
			// A redirect from AppSec is an error, never something to follow.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     60 * time.Second,
				DisableCompression:  true,
			},
		},
		sem: make(chan struct{}, maxInFlight),
		now: time.Now,
	}
}

// Headers that describe the connection between two hops, not the request.
var skipHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Content-Length": true, "Host": true,
}

const headerPrefix = "X-Crowdsec-Appsec-"

// Check asks AppSec about r.
func (c *Client) Check(ctx context.Context, r Request) Verdict {
	c.checked.Add(1)
	if c.circuitOpen() {
		c.skipped.Add(1)
		return c.failure("AppSec is not answering (paused after repeated failures)", false)
	}
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	default:
		c.skipped.Add(1)
		return c.failure("too many AppSec calls at once", false)
	}

	req, err := c.build(ctx, r)
	if err != nil {
		return c.failure("cannot build the AppSec request: "+err.Error(), true)
	}
	start := c.now()
	resp, err := c.http.Do(req)
	c.nanos.Add(int64(c.now().Sub(start)))
	c.timed.Add(1)
	if err != nil {
		return c.failure("AppSec did not answer: "+shorten(err), true)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))

	switch resp.StatusCode {
	case http.StatusOK:
		c.success()
		return Verdict{}
	case http.StatusForbidden:
		c.success()
		c.blocked.Add(1)
		return Verdict{Blocked: true, Action: actionOf(body)}
	case http.StatusUnauthorized:
		return c.failure("AppSec refused the API key (401): use the bouncer key the plugin already has", true)
	default:
		return c.failure("AppSec answered HTTP "+strconv.Itoa(resp.StatusCode), true)
	}
}

func (c *Client) build(ctx context.Context, r Request) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.s.URL, nil)
	if err != nil {
		return nil, err
	}
	for name, values := range r.Header {
		canon := textproto.CanonicalMIMEHeaderKey(name)
		// Never pass on something a visitor wrote in our own namespace: it could fake the client
		// address or the key.
		if skipHeaders[canon] || strings.HasPrefix(canon, headerPrefix) {
			continue
		}
		for _, v := range values {
			req.Header.Add(canon, v)
		}
	}
	req.Header.Set("X-Crowdsec-Appsec-Ip", r.IP)
	req.Header.Set("X-Crowdsec-Appsec-Uri", r.URI)
	req.Header.Set("X-Crowdsec-Appsec-Host", r.Host)
	req.Header.Set("X-Crowdsec-Appsec-Verb", r.Method)
	req.Header.Set("X-Crowdsec-Appsec-Api-Key", c.s.APIKey)
	req.Header.Set("X-Crowdsec-Appsec-User-Agent", r.UserAgent)
	req.Header.Set("X-Crowdsec-Appsec-Http-Version", strconv.Itoa(r.HTTPVersion))
	return req, nil
}

// actionOf reads the action ("ban", "captcha"…) from AppSec's 403 body; a body that cannot be
// read is still a block.
func actionOf(body []byte) string {
	var v struct {
		Action string `json:"action"`
	}
	if json.Unmarshal(body, &v) != nil || v.Action == "" {
		return "ban"
	}
	return v.Action
}

func shorten(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		s := err.Error()
		if len(s) > 120 {
			s = s[:120]
		}
		return s
	}
}

// failure builds the verdict for an AppSec problem. count says whether it counts towards the
// circuit breaker (a call that was never made does not).
func (c *Client) failure(reason string, count bool) Verdict {
	c.failures.Add(1)
	c.mu.Lock()
	c.lastErr, c.lastErrAt = reason, c.now()
	if count {
		c.consecutive++
		if c.consecutive >= breakerFailures {
			c.openUntil = c.now().Add(breakerPause)
			c.consecutive = 0
		}
	}
	c.mu.Unlock()
	return Verdict{Failed: true, Blocked: c.s.OnFailure == FailBlock, Action: "unavailable", Reason: reason}
}

func (c *Client) success() {
	c.mu.Lock()
	c.consecutive = 0
	c.lastOKAt = c.now()
	c.mu.Unlock()
}

func (c *Client) circuitOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now().Before(c.openUntil)
}

// Status reports the counters.
func (c *Client) Status() Status {
	s := Status{
		Enabled: true, URL: Redact(c.s.URL), Timeout: c.s.Timeout.String(), OnFailure: c.s.OnFailure,
		Checked: c.checked.Load(), Allowed: c.allowedNow(), Blocked: c.blocked.Load(),
		Failures: c.failures.Load(), Skipped: c.skipped.Load(), CircuitOpen: c.circuitOpen(),
	}
	if n := c.timed.Load(); n > 0 {
		s.AvgMillis = float64(c.nanos.Load()) / float64(n) / 1e6
	}
	c.mu.Lock()
	s.LastError, s.LastErrorAt, s.LastOKAt = c.lastErr, c.lastErrAt, c.lastOKAt
	c.mu.Unlock()
	return s
}

// Counters are the cumulative totals, kept across restarts.
type Counters struct {
	Checked, Allowed, Blocked, Failures, Skipped int64
	Nanos, Timed                                 int64
}

// Counters returns the cumulative totals.
func (c *Client) Counters() Counters {
	return Counters{c.checked.Load(), c.allowedNow(), c.blocked.Load(), c.failures.Load(), c.skipped.Load(), c.nanos.Load(), c.timed.Load()}
}

// Restore adds saved totals to the counters (call it before the client is used).
func (c *Client) Restore(k Counters) {
	c.checked.Add(k.Checked)
	c.blocked.Add(k.Blocked)
	c.failures.Add(k.Failures)
	c.skipped.Add(k.Skipped)
	c.nanos.Add(k.Nanos)
	c.timed.Add(k.Timed)
}

// Redact removes credentials and query from an address before it is shown or logged.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// allowedNow is what was checked and neither blocked nor failed. It is derived, so the three figures
// always add up (an older stats.json that saved a different "allowed" is corrected by this).
func (c *Client) allowedNow() int64 {
	if a := c.checked.Load() - c.blocked.Load() - c.failures.Load(); a > 0 {
		return a
	}
	return 0
}

// raise lifts v to at least min.
func raise(v *atomic.Int64, min int64) {
	for {
		cur := v.Load()
		if cur >= min || v.CompareAndSwap(cur, min) {
			return
		}
	}
}

// Floor makes the checked and blocked totals at least k.Checked and k.Blocked (a calibration, not an
// addition: repeating it changes nothing). Checked never ends below blocked plus failures.
func (c *Client) Floor(k Counters) {
	raise(&c.blocked, k.Blocked)
	raise(&c.checked, k.Checked)
	raise(&c.checked, c.blocked.Load()+c.failures.Load())
}
