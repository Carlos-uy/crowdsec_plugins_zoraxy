package bouncer

import (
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
