package insights

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// A trimmed exposition using only metric names from the CrowdSec documentation.
// All names below (hosts, machines, scenarios) are fictional.
const sample = `# TYPE cs_active_decisions gauge
cs_active_decisions{action="ban",origin="CAPI",reason="crowdsecurity/ssh-bf"} 9000
cs_active_decisions{action="ban",origin="CAPI",reason="crowdsecurity/http-probing"} 1000
cs_active_decisions{action="ban",origin="crowdsec",reason="crowdsecurity/ssh-bf"} 12
cs_active_decisions{action="captcha",origin="cscli",reason="manual"} 0
# TYPE cs_alerts gauge
cs_alerts{kind="remediation",reason="crowdsecurity/ssh-bf"} 5
cs_alerts{kind="remediation",reason="crowdsecurity/http-probing"} 2
# TYPE cs_bucket_overflowed_total counter
cs_bucket_overflowed_total{name="crowdsecurity/ssh-bf"} 7
cs_bucket_overflowed_total{name="crowdsecurity/http-probing"} 3
cs_bucket_overflowed_total{name="crowdsecurity/never"} 0
# TYPE cs_lapi_bouncer_requests_total counter
cs_lapi_bouncer_requests_total{bouncer="zoraxy-test",method="GET",route="/v1/decisions/stream"} 100
cs_lapi_bouncer_requests_total{bouncer="zoraxy-test",method="POST",route="/v1/usage-metrics"} 20
cs_lapi_bouncer_requests_total{bouncer="other",method="GET",route="/v1/decisions"} 4
# TYPE cs_lapi_decisions_ok_total counter
cs_lapi_decisions_ok_total{bouncer="other"} 3
# TYPE cs_lapi_decisions_ko_total counter
cs_lapi_decisions_ko_total{bouncer="other"} 1
# TYPE cs_machines_last_heartbeat_timestamp gauge
cs_machines_last_heartbeat_timestamp{machine="agent-1"} 1700000000
# TYPE cs_capi_last_pull_timestamp gauge
cs_capi_last_pull_timestamp 1700000100
# TYPE cs_capi_errors_total counter
cs_capi_errors_total{operation="pull"} 2
# TYPE cs_info gauge
cs_info{version="v0.0.0-test"} 1
# TYPE cs_lapi_machine_requests_total counter
cs_lapi_machine_requests_total{machine="agent-1",method="GET",route="/v1/heartbeat"} 30
cs_lapi_machine_requests_total{machine="agent-1",method="POST",route="/v1/alerts"} 2
cs_lapi_machine_requests_total{machine="agent-1",method="GET",route="/v1/allowlists"} 8
cs_lapi_machine_requests_total{machine="ui",method="GET",route="/v1/alerts"} 60
# TYPE cs_node_wl_hits_total counter
cs_node_wl_hits_total{name="fiction/list-a",reason="a"} 900
cs_node_wl_hits_total{name="fiction/list-b",reason="b"} 100
# TYPE cs_node_wl_hits_ok_total counter
cs_node_wl_hits_ok_total{name="fiction/list-a",reason="a"} 250
# TYPE cs_parser_hits_total counter
cs_parser_hits_total{source="a.log",type="file"} 1000
# TYPE cs_parser_hits_ko_total counter
cs_parser_hits_ko_total{source="a.log",type="file"} 250
# TYPE cs_parsing_time_seconds histogram
cs_parsing_time_seconds_bucket{source="a.log",type="file",le="0.001"} 800
cs_parsing_time_seconds_bucket{source="a.log",type="file",le="+Inf"} 1000
cs_parsing_time_seconds_sum{source="a.log",type="file"} 0.6
cs_parsing_time_seconds_count{source="a.log",type="file"} 1000
`

func fill(t *testing.T, s Settings) *Snapshot {
	t.Helper()
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	out := &Snapshot{Enabled: true}
	Fill(out, fams, s, time.Unix(1700000160, 0))
	return out
}

func TestFillAllSections(t *testing.T) {
	out := fill(t, Settings{Enabled: true})
	if d := out.Decisions; d == nil || d.Total != 10012 || d.ByOrigin[0].Name != "CAPI" || d.ByOrigin[0].Value != 10000 {
		t.Fatalf("decisions: %+v", d)
	}
	for _, c := range out.Decisions.ByAction {
		if c.Value <= 0 {
			t.Fatalf("zero row kept: %+v", c)
		}
	}
	if a := out.Alerts; a == nil || a.Total != 7 || a.ByReason[0].Name != "crowdsecurity/ssh-bf" {
		t.Fatalf("alerts: %+v", a)
	}
	if sc := out.Scenarios; sc == nil || sc.Overflowed != 10 || len(sc.TopOverflowed) != 2 {
		t.Fatalf("scenarios: %+v", sc)
	}
	l := out.LAPI
	if l == nil || len(l.Bouncers) != 2 || l.Bouncers[0].Name != "zoraxy-test" || l.Bouncers[0].Requests != 120 {
		t.Fatalf("lapi bouncers: %+v", l)
	}
	if l.Bouncers[1].DecisionsOK != 3 || l.Bouncers[1].DecisionsKO != 1 {
		t.Fatalf("lapi decisions: %+v", l.Bouncers[1])
	}
	if len(l.Machines) != 1 || l.Machines[0].AgeSeconds != 160 {
		t.Fatalf("machines: %+v", l.Machines)
	}
	if c := out.CAPI; c == nil || c.AgeSeconds != 60 || c.Errors[0].Name != "pull" || c.Errors[0].Value != 2 {
		t.Fatalf("capi: %+v", c)
	}
	if i := out.Info; i == nil || i.Labels["version"] != "v0.0.0-test" {
		t.Fatalf("info: %+v", i)
	}
	if len(out.Missing) != 0 {
		t.Fatalf("missing: %v", out.Missing)
	}
}

func TestOverviewTotals(t *testing.T) {
	o := fill(t, Settings{Enabled: true}).Overview
	if o == nil {
		t.Fatal("overview missing")
	}
	if o.RemediationCalls != 124 || o.Bouncers != 2 {
		t.Fatalf("remediation: %+v", o)
	}
	if o.AlertsSent != 2 || o.MachineCalls != 100 || o.Heartbeats != 30 {
		t.Fatalf("log processor: %+v", o)
	}
	if o.AppSecRequests != 0 || o.AppSecBlocked != 0 {
		t.Fatalf("appsec should be zero when not running: %+v", o)
	}
	if o.AllowlistHits != 1000 || o.AllowlistAllowed != 250 {
		t.Fatalf("allowlist: %+v", o)
	}
	if o.ParserEvents != 1000 || o.Unparsed != 250 || o.ParsedPercent != 75 {
		t.Fatalf("parser: %+v", o)
	}
	if o.ParseAvgMicros < 599.9 || o.ParseAvgMicros > 600.1 {
		t.Fatalf("average parse time: %v", o.ParseAvgMicros)
	}
}

func TestOverviewWithoutCountersIsMissing(t *testing.T) {
	out := &Snapshot{}
	Fill(out, map[string]*dto.MetricFamily{}, Settings{Enabled: true, Sections: []string{SectionOverview}}, time.Unix(0, 0))
	if out.Overview != nil || len(out.Missing) != 1 || out.Missing[0] != SectionOverview {
		t.Fatalf("%+v", out)
	}
}

func TestSectionsAreIndependent(t *testing.T) {
	out := fill(t, Settings{Enabled: true, Sections: []string{SectionAlerts}})
	if out.Alerts == nil {
		t.Fatal("alerts should be on")
	}
	if out.Decisions != nil || out.Scenarios != nil || out.LAPI != nil || out.CAPI != nil || out.Info != nil {
		t.Fatalf("other sections must stay off: %+v", out)
	}
	if off := fill(t, Settings{Enabled: false}); off.Alerts != nil || off.Decisions != nil {
		t.Fatal("disabled collector must fill nothing")
	}
}

func TestCAPIActiveDecisionsAndUnreportedPull(t *testing.T) {
	if c := fill(t, Settings{Enabled: true}).CAPI; c == nil || c.Active != 10000 {
		t.Fatalf("active community decisions: %+v", c)
	}
	// CrowdSec may leave the gauge at 0 although the community list is loaded.
	expo := "# TYPE cs_capi_last_pull_timestamp gauge\ncs_capi_last_pull_timestamp 0\n" +
		"# TYPE cs_active_decisions gauge\n" +
		"cs_active_decisions{action=\"ban\",origin=\"CAPI\",reason=\"a\"} 14788\n" +
		"cs_active_decisions{action=\"ban\",origin=\"CAPI\",reason=\"b\"} 265\n" +
		"cs_active_decisions{action=\"ban\",origin=\"lists\",reason=\"c\"} 2300\n" +
		"cs_active_decisions{action=\"ban\",origin=\"crowdsec\",reason=\"d\"} 7\n"
	parser := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := parser.TextToMetricFamilies(strings.NewReader(expo))
	if err != nil {
		t.Fatal(err)
	}
	out := &Snapshot{}
	Fill(out, fams, Settings{Enabled: true, Sections: []string{SectionCAPI}}, time.Unix(1700000160, 0))
	c := out.CAPI
	if c == nil || c.AgeSeconds != -1 || c.Active != 15053 { // only the CAPI origin counts
		t.Fatalf("%+v", c)
	}
	// Without the decisions section the number is still available.
	if out.Decisions != nil {
		t.Fatal("the decisions section was not requested")
	}
}

func TestMissingMetricsAreReported(t *testing.T) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, _ := p.TextToMetricFamilies(strings.NewReader("# TYPE cs_info gauge\ncs_info 1\n"))
	out := &Snapshot{}
	Fill(out, fams, Settings{Enabled: true}, time.Now())
	if out.Info == nil || len(out.Missing) != 6 {
		t.Fatalf("info=%v missing=%v", out.Info, out.Missing)
	}
}

func TestFetchErrorsAndSuccess(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(sample)) }))
	defer ok.Close()
	c := New()
	s := c.Fetch(context.Background(), Settings{Enabled: true, URL: ok.URL})
	if s.Error != "" || s.Decisions == nil {
		t.Fatalf("expected data, got %+v", s)
	}

	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	if s := c.Fetch(context.Background(), Settings{Enabled: true, URL: bad.URL}); !strings.Contains(s.Error, "HTTP 404") {
		t.Fatalf("404: %q", s.Error)
	}

	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>no</html>")) }))
	defer junk.Close()
	if s := c.Fetch(context.Background(), Settings{Enabled: true, URL: junk.URL}); !strings.Contains(s.Error, "not Prometheus") {
		t.Fatalf("junk: %q", s.Error)
	}

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, ok.URL, http.StatusFound) }))
	defer redir.Close()
	if s := c.Fetch(context.Background(), Settings{Enabled: true, URL: redir.URL}); s.Error == "" || s.Decisions != nil {
		t.Fatalf("a redirect must not be followed: %+v", s)
	}

	// The error must not leak the configured address.
	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.URL
	closed.Close()
	if s := c.Fetch(context.Background(), Settings{Enabled: true, URL: addr}); s.Error == "" || strings.Contains(s.Error, strings.TrimPrefix(addr, "http://")) {
		t.Fatalf("error leaks the address: %q", s.Error)
	}
}

func TestRunFetchesOnlyWhenEnabled(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(sample))
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	off := New()
	go off.Run(ctx, func() Settings { return Settings{Enabled: false, URL: srv.URL, Refresh: time.Hour} })
	time.Sleep(100 * time.Millisecond)
	if hits.Load() != 0 || off.Snapshot().Enabled {
		t.Fatal("disabled collector must not fetch")
	}

	on := New()
	go on.Run(ctx, func() Settings { return Settings{Enabled: true, URL: srv.URL, Refresh: time.Hour} })
	deadline := time.Now().Add(2 * time.Second)
	for !on.Snapshot().Enabled && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !on.Snapshot().Enabled || on.Snapshot().Decisions == nil || hits.Load() == 0 {
		t.Fatalf("enabled collector should have data: %+v", on.Snapshot())
	}
}

func TestValidateURL(t *testing.T) {
	for _, ok := range []string{DefaultURL, "https://crowdsec.example.com:6060/metrics"} {
		if err := ValidateURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://x/metrics", "127.0.0.1:6060/metrics", "http://"} {
		if ValidateURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
