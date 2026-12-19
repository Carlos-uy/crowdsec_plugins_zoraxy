package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

func newServer(t *testing.T) (*Server, http.Handler) { return newServerWith(t, nil) }

func newServerWith(t *testing.T, mut func(*config.PluginConfig)) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	cfg := &config.PluginConfig{AgentUrl: "http://127.0.0.1:1"}
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	m, err := bouncer.New(bouncer.Options{Logger: logger, Config: cfg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Logger: logger, Manager: m}
	mux := http.NewServeMux()
	s.Handler(mux)
	return s, mux
}

func do(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(csrfHeader, "test-token") // what Zoraxy adds to every proxied request
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStateChangingEndpointsArePOSTOnly(t *testing.T) {
	_, h := newServer(t)
	for _, p := range []string{"/api/allow-add?ip=203.0.113.1", "/api/allow-remove?ip=203.0.113.1", "/api/config"} {
		if p != "/api/config" {
			if rec := do(h, http.MethodGet, p, ""); rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s = %d", p, rec.Code)
			}
		}
	}
	if rec := do(h, http.MethodPut, "/api/config", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT config = %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/status", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d", rec.Code)
	}
}

func TestStatusNeverContainsTheAPIKey(t *testing.T) {
	_, h := newServerWith(t, func(c *config.PluginConfig) { c.APIKey = "super-secret-key-123" })
	for _, p := range []string{"/api/status", "/api/config"} {
		out := do(h, http.MethodGet, p, "").Body.String()
		if strings.Contains(out, "super-secret") {
			t.Errorf("%s leaks the API key", p)
		}
	}
	var st StatusResponse
	if err := json.Unmarshal(do(h, http.MethodGet, "/api/status", "").Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Config.APIKeySet || st.Onboarding {
		t.Errorf("a configured key must show as set: %+v", st.Status)
	}
}

// The configuration is written by hand in config.yaml: the API has no way to change it.
func TestConfigurationCannotBeChangedThroughTheAPI(t *testing.T) {
	s, h := newServer(t)
	before := *s.Manager.Config()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, body := range []string{`{}`, `{"block_mode":"deny"}`, `{"agent_url":"http://127.0.0.1:2"}`, `{"api_key":"other"}`, `{"insights_enabled":true}`} {
			if rec := do(h, method, "/api/config", body); rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s /api/config %s = %d, want 405", method, body, rec.Code)
			}
		}
	}
	if after := s.Manager.Config(); after.BlockMode != before.BlockMode || after.AgentUrl != before.AgentUrl || after.InsightsEnabled {
		t.Errorf("the configuration changed: %+v", after)
	}
	if _, err := os.Stat("config.yaml"); err == nil {
		t.Error("the API wrote config.yaml")
	}
}

// A request that did not come through Zoraxy (no X-Zoraxy-Csrf header) must not change anything.
func TestStateChangesNeedTheZoraxyCSRFHeader(t *testing.T) {
	s, h := newServer(t)
	raw := func(target string) int {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(""))
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, target := range []string{"/api/allow-add?ip=203.0.113.9", "/api/allow-remove?ip=203.0.113.9"} {
		if code := raw(target); code != http.StatusForbidden {
			t.Errorf("%s without the header = %d, want 403", target, code)
		}
	}
	if len(s.Manager.Allow.Entries()) != 0 {
		t.Error("a request without the header changed the state")
	}
	if rec := do(h, http.MethodPost, "/api/allow-add?ip=203.0.113.9", ""); rec.Code != 200 {
		t.Errorf("with the header = %d", rec.Code)
	}
	// reads stay open: they change nothing
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Errorf("GET status without the header = %d", rec.Code)
	}
}

func TestAllowlistAndCheck(t *testing.T) {
	s, h := newServer(t)
	s.Manager.Cache().Apply(&models.DecisionsStreamResponse{New: []*models.Decision{{
		ID: 1, Scope: ptr("ip"), Value: ptr("203.0.113.10"), Type: ptr("ban"), Origin: ptr("crowdsec"), Scenario: ptr("x/y"),
	}}})
	var res struct {
		Banned   bool   `json:"banned"`
		Exempt   string `json:"exempt"`
		Scenario string `json:"scenario"`
	}
	get := func() {
		res.Banned, res.Exempt, res.Scenario = false, "", ""
		_ = json.Unmarshal(do(h, http.MethodGet, "/api/check-ip?ip=203.0.113.10", "").Body.Bytes(), &res)
	}
	get()
	if !res.Banned || res.Exempt != "" || res.Scenario != "x/y" {
		t.Errorf("check = %+v", res)
	}
	if rec := do(h, http.MethodPost, "/api/allow-add?ip=203.0.113.10", ""); rec.Code != 200 {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	get()
	if res.Exempt != "allowlist" {
		t.Errorf("check after add = %+v", res)
	}
	if rec := do(h, http.MethodPost, "/api/allow-add?ip=0.0.0.0/0", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("a range matching everyone was accepted: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/allow-remove?ip=203.0.113.10", ""); rec.Code != 200 {
		t.Errorf("remove = %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/check-ip?ip=nope", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid IP = %d", rec.Code)
	}
}

func TestBlockPageEndpoint(t *testing.T) {
	_, h := newServer(t)
	var out struct{ HTML string }
	rec := do(h, http.MethodGet, "/api/block-page", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !strings.Contains(out.HTML, "203.0.113.10") {
		t.Errorf("preview lacks the sample IP: %q", out.HTML)
	}
	rec = do(h, http.MethodGet, "/api/block-page?default=1", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !strings.Contains(out.HTML, "{{IP}}") {
		t.Error("the template must keep its placeholders")
	}
}

func ptr(s string) *string { return &s }

func TestInsightsStartOffAndTheViewShowsTheFile(t *testing.T) {
	_, h := newServer(t)
	var st StatusResponse
	rec := do(h, http.MethodGet, "/api/status", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Config.InsightsEnabled || st.Insights == nil || st.Insights.Enabled {
		t.Fatalf("insights must start off: %+v", st.Config)
	}
	_, h2 := newServerWith(t, func(c *config.PluginConfig) {
		c.InsightsEnabled, c.InsightsSections, c.InsightsRefresh = true, []string{"alerts"}, "10s"
		c.BlockMode, c.Origins = config.BlockModeDeny, []string{"crowdsec"}
	})
	var st2 StatusResponse
	if err := json.Unmarshal(do(h2, http.MethodGet, "/api/status", "").Body.Bytes(), &st2); err != nil {
		t.Fatal(err)
	}
	c := st2.Config
	if !c.InsightsEnabled || len(c.InsightsSections) != 1 || c.InsightsRefresh != "10s" || c.BlockMode != config.BlockModeDeny || len(c.Origins) != 1 {
		t.Fatalf("the view does not show the configuration: %+v", c)
	}
}

func TestStatusReportsTheInterfaceLanguage(t *testing.T) {
	get := func(mut func(*config.PluginConfig)) string {
		_, h := newServerWith(t, mut)
		var st StatusResponse
		if err := json.Unmarshal(do(h, http.MethodGet, "/api/status", "").Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st.Config.Language
	}
	if got := get(func(c *config.PluginConfig) {}); got != "en" {
		t.Fatalf("default language: %q", got)
	}
	if got := get(func(c *config.PluginConfig) { c.Language = config.LangES }); got != "es" {
		t.Fatalf("Spanish: %q", got)
	}
}

func TestStatusShowsAppSecOnlyWhenOn(t *testing.T) {
	get := func(mut func(*config.PluginConfig)) StatusResponse {
		_, h := newServerWith(t, mut)
		var st StatusResponse
		if err := json.Unmarshal(do(h, http.MethodGet, "/api/status", "").Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	off := get(func(c *config.PluginConfig) {})
	if off.AppSec.Enabled || off.Config.AppSecEnabled {
		t.Fatalf("AppSec must start off: %+v", off.AppSec)
	}
	on := get(func(c *config.PluginConfig) {
		c.AppSecEnabled, c.AppSecURL, c.AppSecOnFailure = true, "http://user:pw@127.0.0.1:7422/", "block"
	})
	if !on.AppSec.Enabled || on.AppSec.OnFailure != "block" || !on.Config.AppSecEnabled {
		t.Fatalf("%+v", on.AppSec)
	}
	if b, _ := json.Marshal(on); strings.Contains(string(b), "pw@") {
		t.Fatal("credentials in the URL leaked into the status")
	}
}
