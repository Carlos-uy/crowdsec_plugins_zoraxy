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

func newServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	cfg := &config.PluginConfig{AgentUrl: "http://127.0.0.1:1"}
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
	s, h := newServer(t)
	cfg := s.Manager.Config().Clone()
	cfg.APIKey = "super-secret-key-123" // connection settings come from config.yaml, not from the API
	if err := s.Manager.Apply(cfg); err != nil {
		t.Fatal(err)
	}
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
		t.Errorf("status after setting the key: %+v", st.Status)
	}
	if s.Manager.Config().APIKey != "super-secret-key-123" {
		t.Error("key not stored")
	}
	if fi, err := os.Stat("config.yaml"); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("config.yaml: %v %v", fi, err)
	}
}

func TestConfigValidationAndKeepKey(t *testing.T) {
	s, h := newServer(t)
	cfg := s.Manager.Config().Clone()
	cfg.APIKey = "k1"
	if err := s.Manager.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"unknown_field":1}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field accepted: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"ip_source":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid ip_source accepted: %d", rec.Code)
	}
	if got := s.Manager.Config().IPSource; got == "bogus" {
		t.Error("an invalid config was applied")
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"log_level":"info"}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if s.Manager.Config().APIKey != "k1" {
		t.Error("a save from the UI must keep the current key")
	}
}

// The connection settings are edited by hand in config.yaml: the API refuses them, so memory
// and file can never diverge.
func TestConnectionSettingsAreNotAcceptedByTheAPI(t *testing.T) {
	s, h := newServer(t)
	before := s.Manager.Config().AgentUrl
	for _, body := range []string{
		`{"agent_url":"http://127.0.0.1:2"}`, `{"api_key":"other"}`, `{"lapi_ca_cert_path":"/x.pem"}`,
		`{"lapi_cert_path":"/x.pem"}`, `{"lapi_key_path":"/x.key"}`, `{"lapi_insecure_skip_verify":true}`,
		`{"insights_metrics_url":"http://127.0.0.1:2/metrics"}`,
	} {
		if rec := do(h, http.MethodPost, "/api/config", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d", body, rec.Code)
		}
	}
	if c := s.Manager.Config(); c.AgentUrl != before || c.APIKey == "other" || c.LAPIInsecureSkipVerify {
		t.Errorf("a connection setting was applied: %+v", c)
	}
}

// A request that did not come through Zoraxy (no X-Zoraxy-Csrf header) must not change anything.
func TestStateChangesNeedTheZoraxyCSRFHeader(t *testing.T) {
	s, h := newServer(t)
	raw := func(target, body string) int {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, c := range []struct{ target, body string }{
		{"/api/allow-add?ip=203.0.113.9", ""}, {"/api/allow-remove?ip=203.0.113.9", ""},
		{"/api/config", `{"block_mode":"deny"}`},
	} {
		if code := raw(c.target, c.body); code != http.StatusForbidden {
			t.Errorf("%s without the header = %d, want 403", c.target, code)
		}
	}
	if len(s.Manager.Allow.Entries()) != 0 || s.Manager.Config().BlockMode == "deny" {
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

func TestInsightsSettingsAndStatus(t *testing.T) {
	s, h := newServer(t)
	var st StatusResponse
	rec := do(h, http.MethodGet, "/api/status", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Config.InsightsEnabled || st.Insights == nil || st.Insights.Enabled {
		t.Fatalf("insights must start off: %+v", st.Config)
	}
	for _, body := range []string{`{"insights_refresh":"1s"}`, `{"insights_sections":["nope"]}`} {
		if rec := do(h, http.MethodPost, "/api/config", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d", body, rec.Code)
		}
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"insights_enabled":true,"insights_sections":["alerts"],"insights_refresh":"10s"}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	c := s.Manager.Config()
	if !c.InsightsEnabled || len(c.InsightsSections) != 1 || c.InsightsRefresh != "10s" {
		t.Fatalf("not applied: %+v", c)
	}
	if v := viewOf(c); !v.InsightsEnabled || v.InsightsSections[0] != "alerts" {
		t.Fatalf("view: %+v", v)
	}
}
