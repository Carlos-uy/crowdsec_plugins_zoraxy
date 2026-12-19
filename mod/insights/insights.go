// Package insights reads CrowdSec's own Prometheus metrics endpoint and turns it into data the
// plugin UI can show: a totals row, active decisions, alerts, scenarios, Local API clients and the Central API.
//
// Everything here is read-only and off the request path: one HTTP GET every few seconds, in its
// own goroutine, and only while the feature is enabled. The result is an immutable Snapshot
// behind an atomic pointer.
//
// Metric names and labels follow the official documentation
// (https://docs.crowdsec.net/docs/observability/prometheus). CrowdSec exposes no per-IP data
// here, so these are totals and breakdowns, not lists of addresses.
package insights

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"sync/atomic"
	"syscall"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// Sections that can be switched on and off independently.
const (
	SectionOverview  = "overview"  // cs_lapi_*_requests_total, cs_appsec_*, cs_node_wl_hits_*, cs_parser_hits_*, cs_parsing_time_seconds
	SectionDecisions = "decisions" // cs_active_decisions
	SectionAlerts    = "alerts"    // cs_alerts
	SectionScenarios = "scenarios" // cs_bucket_overflowed_total
	SectionLAPI      = "lapi"      // cs_lapi_*, cs_machines_last_heartbeat_timestamp
	SectionCAPI      = "capi"      // cs_capi_*
	SectionInfo      = "info"      // cs_info
)

// AllSections lists every section in display order.
var AllSections = []string{SectionOverview, SectionDecisions, SectionAlerts, SectionScenarios, SectionLAPI, SectionCAPI, SectionInfo}

const (
	DefaultURL     = "http://127.0.0.1:6060/metrics"
	DefaultRefresh = "30s"
	MinRefresh     = 5 * time.Second

	maxBody  = 8 << 20 // a full-level CrowdSec exposition is a few hundred KiB at most
	topLimit = 8
	timeout  = 5 * time.Second
)

// ValidSection reports whether name is a known section.
func ValidSection(name string) bool { return slices.Contains(AllSections, name) }

// Settings is what the collector needs from the configuration.
type Settings struct {
	Enabled  bool
	URL      string
	Refresh  time.Duration
	Sections []string // empty = all
}

// Has reports whether a section is enabled.
func (s Settings) Has(section string) bool {
	return s.Enabled && (len(s.Sections) == 0 || slices.Contains(s.Sections, section))
}

// ValidateURL checks that raw is an http(s) address with a host.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be an http:// or https:// address (got %q)", raw)
	}
	return nil
}

// Count is a named number.
type Count struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}

// Overview is the row of totals CrowdSec's own console shows: remediation calls, log processor
// traffic, AppSec, allowlist hits and parser health. Every field is a sum over all label values.
type Overview struct {
	RemediationCalls int64   `json:"remediationCalls"` // cs_lapi_bouncer_requests_total
	Bouncers         int     `json:"bouncers"`         // distinct bouncer identities in it
	AlertsSent       int64   `json:"alertsSent"`       // cs_lapi_machine_requests_total, POST /v1/alerts
	MachineCalls     int64   `json:"machineCalls"`     // cs_lapi_machine_requests_total, all routes
	Heartbeats       int64   `json:"heartbeats"`       // cs_lapi_machine_requests_total, /v1/heartbeat
	AppSecRequests   int64   `json:"appsecRequests"`   // cs_appsec_reqs_total (0 when AppSec is not running)
	AppSecBlocked    int64   `json:"appsecBlocked"`    // cs_appsec_block_total
	AllowlistHits    int64   `json:"allowlistHits"`    // cs_node_wl_hits_total
	AllowlistAllowed int64   `json:"allowlistAllowed"` // cs_node_wl_hits_ok_total
	ParserEvents     int64   `json:"parserEvents"`     // cs_parser_hits_total
	Unparsed         int64   `json:"unparsed"`         // cs_parser_hits_ko_total
	ParsedPercent    float64 `json:"parsedPercent"`    // -1 when no event was read yet
	ParseAvgMicros   float64 `json:"parseAvgMicros"`   // cs_parsing_time_seconds sum/count, -1 when unknown
}

// Decisions comes from cs_active_decisions.
type Decisions struct {
	Total    int64   `json:"total"`
	ByOrigin []Count `json:"byOrigin"`
	ByAction []Count `json:"byAction"`
	ByReason []Count `json:"byReason"` // top scenarios
}

// Alerts comes from cs_alerts (CrowdSec excludes Central API alerts from it).
type Alerts struct {
	Total    int64   `json:"total"`
	ByKind   []Count `json:"byKind"`
	ByReason []Count `json:"byReason"`
}

// Scenarios comes from the bucket counters.
type Scenarios struct {
	Overflowed    int64   `json:"overflowed"`
	TopOverflowed []Count `json:"topOverflowed"`
}

// Client is one bouncer or machine seen by the Local API.
type Client struct {
	Name        string `json:"name"`
	Requests    int64  `json:"requests,omitempty"`
	DecisionsOK int64  `json:"decisionsOk,omitempty"`
	DecisionsKO int64  `json:"decisionsKo,omitempty"`
	LastSeen    int64  `json:"lastSeen,omitempty"` // unix seconds (machines: heartbeat)
	AgeSeconds  int64  `json:"ageSeconds"`         // -1 if unknown
}

// LAPI comes from cs_lapi_* and cs_machines_last_heartbeat_timestamp.
type LAPI struct {
	Bouncers []Client `json:"bouncers"`
	Machines []Client `json:"machines"`
}

// CAPI comes from cs_capi_*.
type CAPI struct {
	LastPull   int64 `json:"lastPull"`   // unix seconds, 0 = never
	AgeSeconds int64 `json:"ageSeconds"` // -1 if CrowdSec reports no pull time (it may leave the gauge at 0)
	// Active is how many decisions with origin CAPI (the community list) this CrowdSec has active now.
	// It is what this CrowdSec applies, not the size of the list at CrowdSec.
	Active int64   `json:"active"`
	Errors []Count `json:"errors"` // by operation: pull, push, metrics
}

// Info comes from cs_info; its labels are shown as they are (the documentation lists none).
type Info struct {
	Labels map[string]string `json:"labels"`
}

// Snapshot is one reading of the endpoint. A section is nil when it is disabled or when the
// endpoint did not expose its metrics (see Missing).
type Snapshot struct {
	Enabled   bool       `json:"enabled"`
	Sections  []string   `json:"sections"`
	UpdatedAt time.Time  `json:"updatedAt"`
	Error     string     `json:"error,omitempty"`
	Missing   []string   `json:"missing,omitempty"` // enabled sections the endpoint had no data for
	Overview  *Overview  `json:"overview,omitempty"`
	Decisions *Decisions `json:"decisions,omitempty"`
	Alerts    *Alerts    `json:"alerts,omitempty"`
	Scenarios *Scenarios `json:"scenarios,omitempty"`
	LAPI      *LAPI      `json:"lapi,omitempty"`
	CAPI      *CAPI      `json:"capi,omitempty"`
	Info      *Info      `json:"info,omitempty"`
}

// Collector polls the endpoint while it is enabled.
type Collector struct {
	snap   atomic.Pointer[Snapshot]
	client *http.Client
	now    func() time.Time
}

// New builds a collector (nothing runs until Run).
func New() *Collector {
	c := &Collector{
		client: &http.Client{
			Timeout: timeout,
			// A metrics endpoint has no reason to redirect; following one would let a typo or a
			// hijacked address bounce the request somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}
	c.snap.Store(&Snapshot{})
	return c
}

// Snapshot returns the latest reading (never nil).
func (c *Collector) Snapshot() *Snapshot { return c.snap.Load() }

// Run polls until ctx ends. get returns the current settings, so changes apply without a restart.
func (c *Collector) Run(ctx context.Context, get func() Settings) {
	for {
		s := get()
		wait := time.Minute // idle: look again in a minute
		if s.Enabled {
			c.snap.Store(c.Fetch(ctx, s))
			wait = s.Refresh
			if wait < MinRefresh {
				wait = MinRefresh
			}
		} else if old := c.snap.Load(); old.Enabled || old.Error != "" {
			c.snap.Store(&Snapshot{}) // switched off: drop the old reading
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Fetch reads and parses the endpoint once.
func (c *Collector) Fetch(ctx context.Context, s Settings) *Snapshot {
	out := &Snapshot{Enabled: true, Sections: enabledSections(s), UpdatedAt: c.now()}
	fams, err := c.read(ctx, s.URL)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	Fill(out, fams, s, c.now())
	return out
}

func enabledSections(s Settings) []string {
	var l []string
	for _, n := range AllSections {
		if s.Has(n) {
			l = append(l, n)
		}
	}
	return l
}

func reason(err error) string {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timed out"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &dns):
		return "name not found"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	return "connection failed"
}

func (c *Collector) read(ctx context.Context, rawURL string) (map[string]*dto.MetricFamily, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("invalid metrics address")
	}
	req.Header.Set("Accept", "text/plain")
	resp, err := c.client.Do(req)
	if err != nil {
		// Do not echo the Go error: it contains the address.
		return nil, fmt.Errorf("cannot reach the metrics endpoint: %s", reason(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the metrics endpoint answered HTTP %d (is the Prometheus section enabled in CrowdSec's config.yaml?)", resp.StatusCode)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := parser.TextToMetricFamilies(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("the answer is not Prometheus text: %v", err)
	}
	return fams, nil
}

// Fill extracts the enabled sections from parsed metric families. It is separate from Fetch so
// it can be tested with fixed input.
func Fill(out *Snapshot, fams map[string]*dto.MetricFamily, s Settings, now time.Time) {
	miss := func(section string) { out.Missing = append(out.Missing, section) }

	if s.Has(SectionOverview) {
		if o := overview(fams); o != nil {
			out.Overview = o
		} else {
			miss(SectionOverview)
		}
	}
	if s.Has(SectionDecisions) {
		if f := fams["cs_active_decisions"]; f != nil {
			out.Decisions = decisions(f)
		} else {
			miss(SectionDecisions)
		}
	}
	if s.Has(SectionAlerts) {
		if f := fams["cs_alerts"]; f != nil {
			out.Alerts = alerts(f)
		} else {
			miss(SectionAlerts)
		}
	}
	if s.Has(SectionScenarios) {
		if f := fams["cs_bucket_overflowed_total"]; f != nil {
			out.Scenarios = scenarios(f)
		} else {
			miss(SectionScenarios)
		}
	}
	if s.Has(SectionLAPI) {
		if l := lapi(fams, now); l != nil {
			out.LAPI = l
		} else {
			miss(SectionLAPI)
		}
	}
	if s.Has(SectionCAPI) {
		if c := capi(fams, now); c != nil {
			out.CAPI = c
		} else {
			miss(SectionCAPI)
		}
	}
	if s.Has(SectionInfo) {
		if f := fams["cs_info"]; f != nil && len(f.Metric) > 0 {
			out.Info = &Info{Labels: labels(f.Metric[0])}
		} else {
			miss(SectionInfo)
		}
	}
}

// value reads the number of a counter, gauge or untyped sample.
func value(m *dto.Metric) float64 {
	switch {
	case m.Gauge != nil:
		return m.Gauge.GetValue()
	case m.Counter != nil:
		return m.Counter.GetValue()
	case m.Untyped != nil:
		return m.Untyped.GetValue()
	}
	return 0
}

func labels(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.Label))
	for _, l := range m.Label {
		out[l.GetName()] = l.GetValue()
	}
	return out
}

func label(m *dto.Metric, name string) string {
	for _, l := range m.Label {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

// tally sums values by one label and returns them largest first.
func tally(f *dto.MetricFamily, by string) (list []Count, total int64) {
	sums := map[string]int64{}
	for _, m := range f.Metric {
		v := int64(value(m))
		total += v
		sums[label(m, by)] += v
	}
	return sorted(sums), total
}

func sorted(m map[string]int64) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Name: k, Value: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value > out[j].Value
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func top(l []Count, n int) []Count {
	// Zero rows only add noise (a scenario that never fired, a decision type that expired).
	l = slices.DeleteFunc(slices.Clone(l), func(c Count) bool { return c.Value <= 0 })
	if len(l) > n {
		l = l[:n]
	}
	if l == nil {
		l = []Count{}
	}
	return l
}

func decisions(f *dto.MetricFamily) *Decisions {
	origins, total := tally(f, "origin")
	actions, _ := tally(f, "action")
	reasons, _ := tally(f, "reason")
	return &Decisions{Total: total, ByOrigin: top(origins, topLimit), ByAction: top(actions, topLimit), ByReason: top(reasons, topLimit)}
}

func alerts(f *dto.MetricFamily) *Alerts {
	kinds, total := tally(f, "kind")
	reasons, _ := tally(f, "reason")
	return &Alerts{Total: total, ByKind: top(kinds, topLimit), ByReason: top(reasons, topLimit)}
}

func scenarios(f *dto.MetricFamily) *Scenarios {
	names, total := tally(f, "name")
	return &Scenarios{Overflowed: total, TopOverflowed: top(names, topLimit)}
}

// sum adds every sample of a counter family; a missing family counts as zero.
func sum(f *dto.MetricFamily) (total int64) {
	if f == nil {
		return 0
	}
	for _, m := range f.Metric {
		total += int64(value(m))
	}
	return total
}

// overview builds the totals row. It returns nil only when CrowdSec exposes none of the counters it
// is made of, so that "metrics are off" is told apart from "the numbers are zero" (AppSec, for one,
// has no series at all unless it is running).
func overview(fams map[string]*dto.MetricFamily) *Overview {
	names := []string{"cs_lapi_bouncer_requests_total", "cs_lapi_machine_requests_total", "cs_parser_hits_total", "cs_node_wl_hits_total"}
	found := false
	for _, n := range names {
		if fams[n] != nil {
			found = true
		}
	}
	if !found {
		return nil
	}
	o := &Overview{ParsedPercent: -1, ParseAvgMicros: -1}
	if f := fams["cs_lapi_bouncer_requests_total"]; f != nil {
		o.RemediationCalls = sum(f)
		seen := map[string]bool{}
		for _, m := range f.Metric {
			seen[label(m, "bouncer")] = true
		}
		o.Bouncers = len(seen)
	}
	if f := fams["cs_lapi_machine_requests_total"]; f != nil {
		for _, m := range f.Metric {
			v := int64(value(m))
			o.MachineCalls += v
			switch {
			case label(m, "route") == "/v1/heartbeat":
				o.Heartbeats += v
			case label(m, "route") == "/v1/alerts" && label(m, "method") == "POST":
				o.AlertsSent += v
			}
		}
	}
	o.AppSecRequests = sum(fams["cs_appsec_reqs_total"])
	o.AppSecBlocked = sum(fams["cs_appsec_block_total"])
	o.AllowlistHits = sum(fams["cs_node_wl_hits_total"])
	o.AllowlistAllowed = sum(fams["cs_node_wl_hits_ok_total"])
	o.ParserEvents = sum(fams["cs_parser_hits_total"])
	o.Unparsed = sum(fams["cs_parser_hits_ko_total"])
	if o.ParserEvents > 0 {
		ok := o.ParserEvents - o.Unparsed
		if ok < 0 {
			ok = 0
		}
		o.ParsedPercent = float64(ok) * 100 / float64(o.ParserEvents)
	}
	if f := fams["cs_parsing_time_seconds"]; f != nil {
		var total float64
		var n uint64
		for _, m := range f.Metric {
			if h := m.Histogram; h != nil {
				total += h.GetSampleSum()
				n += h.GetSampleCount()
			}
		}
		if n > 0 {
			o.ParseAvgMicros = total * 1e6 / float64(n)
		}
	}
	return o
}

func age(now time.Time, unix int64) int64 {
	if unix <= 0 {
		return -1
	}
	a := now.Unix() - unix
	if a < 0 {
		a = 0
	}
	return a
}

func lapi(fams map[string]*dto.MetricFamily, now time.Time) *LAPI {
	req, ok1 := fams["cs_lapi_bouncer_requests_total"]
	okF, ok2 := fams["cs_lapi_decisions_ok_total"]
	koF, ok3 := fams["cs_lapi_decisions_ko_total"]
	hb, ok4 := fams["cs_machines_last_heartbeat_timestamp"]
	if !ok1 && !ok2 && !ok3 && !ok4 {
		return nil
	}
	bouncers := map[string]*Client{}
	get := func(n string) *Client {
		if bouncers[n] == nil {
			bouncers[n] = &Client{Name: n, AgeSeconds: -1}
		}
		return bouncers[n]
	}
	if ok1 {
		for _, m := range req.Metric {
			get(label(m, "bouncer")).Requests += int64(value(m))
		}
	}
	if ok2 {
		for _, m := range okF.Metric {
			get(label(m, "bouncer")).DecisionsOK += int64(value(m))
		}
	}
	if ok3 {
		for _, m := range koF.Metric {
			get(label(m, "bouncer")).DecisionsKO += int64(value(m))
		}
	}
	out := &LAPI{Bouncers: []Client{}, Machines: []Client{}}
	for _, c := range bouncers {
		out.Bouncers = append(out.Bouncers, *c)
	}
	sort.Slice(out.Bouncers, func(i, j int) bool {
		a, b := out.Bouncers[i], out.Bouncers[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Name < b.Name
	})
	if ok4 {
		for _, m := range hb.Metric {
			ts := int64(value(m))
			out.Machines = append(out.Machines, Client{Name: label(m, "machine"), LastSeen: ts, AgeSeconds: age(now, ts)})
		}
		sort.Slice(out.Machines, func(i, j int) bool { return out.Machines[i].Name < out.Machines[j].Name })
	}
	return out
}

func capi(fams map[string]*dto.MetricFamily, now time.Time) *CAPI {
	pull, ok1 := fams["cs_capi_last_pull_timestamp"]
	errs, ok2 := fams["cs_capi_errors_total"]
	act, ok3 := fams["cs_active_decisions"]
	if !ok1 && !ok2 && !ok3 {
		return nil
	}
	out := &CAPI{AgeSeconds: -1, Errors: []Count{}}
	if ok3 {
		for _, m := range act.Metric {
			if label(m, "origin") == "CAPI" {
				out.Active += int64(value(m))
			}
		}
	}
	if ok1 && len(pull.Metric) > 0 {
		out.LastPull = int64(value(pull.Metric[0]))
		out.AgeSeconds = age(now, out.LastPull)
	}
	if ok2 {
		l, _ := tally(errs, "operation")
		out.Errors = l
	}
	return out
}
