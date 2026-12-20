package bouncer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

// "Check an IP" must give the same verdict as the real request path, which keeps blocking from
// the cached list whatever the state of the connection to CrowdSec.
func TestCheckAgreesWithTheCacheWhenTheStreamIsDown(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.PluginConfig{AgentUrl: "http://127.0.0.1:1"}
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	m, err := New(Options{Logger: logger, Config: cfg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	s, v, ty, o := "ip", "203.0.113.20", "ban", "crowdsec"
	m.Cache().Apply(&models.DecisionsStreamResponse{New: []*models.Decision{{ID: 1, Scope: &s, Value: &v, Type: &ty, Origin: &o}}})
	if m.state.Load().Running {
		t.Skip("stream running in this setup")
	}
	if res := m.Check("203.0.113.20"); !res.Banned || !res.WouldBlock {
		t.Errorf("banned IP with the stream stopped: %+v", res)
	}
}

func newAllowManager(t *testing.T, dir string, cfg *config.PluginConfig) *Manager {
	t.Helper()
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	m, err := New(Options{Logger: logger, Config: cfg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The allowlist comes from config.yaml; entries of an allowlist.json written by older versions
// keep working (and are reported) so that nobody loses an exception when updating.
func TestAllowlistComesFromConfigAndKeepsLegacyEntries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "allowlist.json"), []byte(`{"entries":["203.0.113.40","nope nope"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m := newAllowManager(t, dir, &config.PluginConfig{AgentUrl: "http://127.0.0.1:1", Allowlist: []string{"198.51.100.0/24", " 203.0.113.41 "}})
	for ip, want := range map[string]string{"198.51.100.9": "allowlist", "203.0.113.41": "allowlist", "203.0.113.40": "allowlist", "203.0.113.42": ""} {
		if got := m.Check(ip).Exempt; got != want {
			t.Errorf("Check(%s).Exempt = %q, want %q", ip, got, want)
		}
	}
	if got := m.AllowLegacy(); len(got) != 1 || got[0] != "203.0.113.40" {
		t.Errorf("legacy entries = %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "allowlist.json")); err != nil {
		t.Error("the old file must be left alone")
	}
}

// A mistake in the allowlist stops blocking (like any invalid setting) but never throws exceptions away.
func TestInvalidAllowlistEntryIsReportedAndValidOnesStillApply(t *testing.T) {
	m := newAllowManager(t, t.TempDir(), &config.PluginConfig{AgentUrl: "http://127.0.0.1:1", Allowlist: []string{"203.0.113.50", "0.0.0.0/0"}})
	if st := m.state.Load(); st.Running || !strings.Contains(st.Error, "allowlist") {
		t.Errorf("state = %+v, want an allowlist error", st)
	}
	if m.Check("203.0.113.50").Exempt != "allowlist" {
		t.Error("the valid entry was dropped")
	}
	if m.Check("8.8.8.8").Exempt != "" {
		t.Error("an invalid range exempted everyone")
	}
}
