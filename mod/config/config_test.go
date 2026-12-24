package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostProcessDefaultsStreamUpdateFrequency(t *testing.T) {
	pluginConfig := PluginConfig{LogLevelString: "warning"}

	if err := pluginConfig.PostProcess(); err != nil {
		t.Fatalf("PostProcess() error = %v", err)
	}
	if pluginConfig.StreamUpdateFrequency != DefaultStreamUpdateFrequency {
		t.Fatalf("StreamUpdateFrequency = %q, want %q", pluginConfig.StreamUpdateFrequency, DefaultStreamUpdateFrequency)
	}
}

func TestLoadConfigCreatesDefaultOnMissingFile(t *testing.T) {
	tmpDir := t.TempDir()
	originalWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd() error = %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(originalWD)
	})

	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir(%q) error = %v", tmpDir, err)
	}

	pluginConfig := PluginConfig{}
	err = pluginConfig.LoadConfig()
	if !errors.Is(err, ErrConfigCreated) {
		t.Fatalf("LoadConfig() error = %v, want ErrConfigCreated", err)
	}

	content, err := os.ReadFile(filepath.Join(tmpDir, "config.yaml"))
	if err != nil {
		t.Fatalf("ReadFile(config.yaml) error = %v", err)
	}
	if len(content) == 0 {
		t.Fatal("config.yaml should not be empty")
	}
}

func TestMissingRequiredFields(t *testing.T) {
	tests := []struct {
		name       string
		cfg        PluginConfig
		wantFields []string
	}{
		{
			name: "missing both api key and agent url",
			cfg: PluginConfig{
				APIKey:   "",
				AgentUrl: "",
			},
			wantFields: []string{"api_key", "agent_url"},
		},
		{
			name: "placeholder api key",
			cfg: PluginConfig{
				APIKey:   PlaceholderAPIKey,
				AgentUrl: "http://127.0.0.1:8080",
			},
			wantFields: []string{"api_key"},
		},
		{
			name: "all required fields present",
			cfg: PluginConfig{
				APIKey:   "real-key",
				AgentUrl: "http://127.0.0.1:8080",
			},
			wantFields: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cfg.MissingRequiredFields()
			if len(got) != len(tc.wantFields) {
				t.Fatalf("MissingRequiredFields() = %v, want %v", got, tc.wantFields)
			}

			for i := range got {
				if got[i] != tc.wantFields[i] {
					t.Fatalf("MissingRequiredFields() = %v, want %v", got, tc.wantFields)
				}
			}
		})
	}
}

func inTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNewConfigFileIsPrivateAndRoundTrips(t *testing.T) {
	dir := inTempDir(t)
	if err := (&PluginConfig{}).LoadConfig(); !errors.Is(err, ErrConfigCreated) {
		t.Fatalf("LoadConfig() = %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("config.yaml mode = %v, want 0600 (it holds the API key)", st.Mode().Perm())
	}

	// The generated file loads, has defaults, and is in onboarding state (no api_key yet).
	var cfg PluginConfig
	if err := cfg.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.MissingRequiredFields(); len(got) != 1 || got[0] != "api_key" {
		t.Errorf("missing = %v", got)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("default config is invalid: %v", err)
	}
	if cfg.IPSource != "auto" || cfg.BlockMode != BlockModeCapture || !cfg.PrivateAllowed() {
		t.Errorf("defaults: %+v", cfg)
	}
}

// writeForTest writes cfg to config.yaml the way a person would edit it: the plugin itself only
// reads that file, it never writes it (apart from creating the default one).
func writeForTest(p *PluginConfig) error {
	if err := p.PostProcess(); err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	return WriteFile("config.yaml", p.Render())
}

func TestSaveAndReload(t *testing.T) {
	inTempDir(t)
	off := false
	cfg := &PluginConfig{
		APIKey: "secret: key # with yaml chars", AgentUrl: "https://crowdsec.example:8080", StreamUpdateFrequency: "30s",
		LogLevelString: "info", IsProxiedBehindCloudflare: true, IPSource: "zoraxy",
		TrustedProxies: []string{"192.168.1.0/24", "10.0.0.2"}, AllowPrivateIPs: &off,
		BlockMode: BlockModeDeny, BlockPageFile: "mine.html", Origins: []string{"crowdsec", "cscli"},
	}
	if err := writeForTest(cfg); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat("config.yaml"); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	var got PluginConfig
	if err := got.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if got.APIKey != cfg.APIKey || got.AgentUrl != cfg.AgentUrl || got.StreamUpdateFrequency != "30s" || got.IPSource != "zoraxy" ||
		got.BlockMode != BlockModeDeny || got.BlockPageFile != "mine.html" || got.PrivateAllowed() ||
		len(got.TrustedProxies) != 2 || len(got.Origins) != 2 || !got.IsProxiedBehindCloudflare || got.LogLevelString != "info" {
		t.Errorf("round trip lost data: %+v", got)
	}
	c := got.Clone()
	c.Origins[0] = "changed"
	c.TrustedProxies[0] = "changed"
	if got.Origins[0] == "changed" || got.TrustedProxies[0] == "changed" {
		t.Error("Clone shares slices")
	}
}

func TestLoadTightensPermissionsOfOldFiles(t *testing.T) {
	dir := inTempDir(t)
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte("api_key: abc\nagent_url: http://127.0.0.1:8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var cfg PluginConfig
	if err := cfg.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestEnvironmentAPIKey(t *testing.T) {
	cfg := PluginConfig{APIKey: "from-file", AgentUrl: "http://127.0.0.1:8080"}
	if cfg.EffectiveAPIKey() != "from-file" || APIKeyFromEnv() {
		t.Fatal("without the variable the file key is used")
	}
	t.Setenv(EnvAPIKey, "  from-env  ")
	if cfg.EffectiveAPIKey() != "from-env" || !APIKeyFromEnv() {
		t.Errorf("EffectiveAPIKey = %q", cfg.EffectiveAPIKey())
	}
	empty := PluginConfig{AgentUrl: "http://127.0.0.1:8080"}
	if got := empty.MissingRequiredFields(); len(got) != 0 {
		t.Errorf("the variable should satisfy api_key, missing = %v", got)
	}
	other := cfg.Clone()
	other.APIKey = "different-file-key"
	if other.EffectiveAPIKey() != "from-env" {
		t.Error("with the variable set, the key in the file does not matter")
	}
}

func TestValidate(t *testing.T) {
	good := func() *PluginConfig {
		c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080"}
		if err := c.PostProcess(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	cases := map[string]func(*PluginConfig){
		"agent_url":                func(c *PluginConfig) { c.AgentUrl = "crowdsec:8080" },
		"agent_url (scheme)":       func(c *PluginConfig) { c.AgentUrl = "ftp://x" },
		"stream_update_frequency":  func(c *PluginConfig) { c.StreamUpdateFrequency = "soon" },
		"stream (too fast)":        func(c *PluginConfig) { c.StreamUpdateFrequency = "10ms" },
		"ip_source":                func(c *PluginConfig) { c.IPSource = "always" },
		"trusted_proxies (broad)":  func(c *PluginConfig) { c.TrustedProxies = []string{"0.0.0.0/0"} },
		"trusted_proxies (junk)":   func(c *PluginConfig) { c.TrustedProxies = []string{"nope"} },
		"block_mode":               func(c *PluginConfig) { c.BlockMode = "explode" },
		"language":                 func(c *PluginConfig) { c.Language = "fr" },
		"block_page_file":          func(c *PluginConfig) { c.BlockPageFile = "page.txt" },
		"origins":                  func(c *PluginConfig) { c.Origins = []string{"a b"} },
		"lapi cert without key":    func(c *PluginConfig) { c.LAPICertPath = "/nonexistent" },
		"lapi_ca_cert_path (file)": func(c *PluginConfig) { c.LAPICAPath = "/nonexistent/ca.pem" },
	}
	for name, mutate := range cases {
		c := good()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: an invalid configuration was accepted", name)
		}
	}
	// All problems are reported together.
	c := good()
	c.AgentUrl, c.BlockMode = "x", "y"
	if err := c.Validate(); err == nil || len(strings.Split(err.Error(), "\n")) < 2 {
		t.Errorf("expected several problems, got %v", err)
	}
}

// After creating the file the plugin keeps running with the defaults (it is not an error to
// start without a key: the person finishes the setup in config.yaml).
func TestFirstRunKeepsDefaultsInMemory(t *testing.T) {
	inTempDir(t)
	cfg := &PluginConfig{}
	if err := cfg.LoadConfig(); !errors.Is(err, ErrConfigCreated) {
		t.Fatalf("LoadConfig() = %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("default configuration is invalid: %v", err)
	}
	if len(cfg.MissingRequiredFields()) == 0 {
		t.Error("a fresh configuration has no API key yet")
	}
}

func TestInsightsDefaultsOffAndValidation(t *testing.T) {
	dir := inTempDir(t)
	_ = dir
	_ = (&PluginConfig{}).LoadConfig() // creates the default file
	var cfg PluginConfig
	if err := cfg.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if cfg.InsightsEnabled {
		t.Fatal("insights must be off by default: nothing may be requested until the user turns it on")
	}
	if s := cfg.InsightsSettings(); s.Enabled || s.URL != "http://127.0.0.1:6060/metrics" || s.Refresh.Seconds() != 30 {
		t.Fatalf("defaults: %+v", s)
	}
	bad := map[string]func(c *PluginConfig){
		"url":     func(c *PluginConfig) { c.InsightsURL = "file:///etc/passwd" },
		"refresh": func(c *PluginConfig) { c.InsightsRefresh = "1s" },
		"section": func(c *PluginConfig) { c.InsightsSections = []string{"decisions", "bogus"} },
	}
	for name, mut := range bad {
		c := cfg.Clone()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: invalid value accepted", name)
		}
	}
	ok := cfg.Clone()
	ok.InsightsEnabled, ok.InsightsSections = true, []string{"alerts", "capi"}
	if err := writeForTest(ok); err != nil {
		t.Fatal(err)
	}
	var back PluginConfig
	if err := back.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	s := back.InsightsSettings()
	if !s.Enabled || !s.Has("alerts") || !s.Has("capi") || s.Has("decisions") {
		t.Fatalf("round trip: %+v", s)
	}
	// Clone must not share the sections slice.
	c2 := back.Clone()
	c2.InsightsSections[0] = "info"
	if back.InsightsSections[0] == "info" {
		t.Fatal("Clone shares InsightsSections")
	}
}

func TestLanguageDefaultsToEnglishAndIsNormalised(t *testing.T) {
	c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080"}
	if err := c.PostProcess(); err != nil || c.Language != LangEN {
		t.Fatalf("default language: %q %v", c.Language, err)
	}
	c = &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080", Language: " ES "}
	if err := c.PostProcess(); err != nil || c.Language != LangES || c.Validate() != nil {
		t.Fatalf("Spanish: %q %v", c.Language, err)
	}
	if !strings.Contains(string(c.Render()), "language: es") {
		t.Fatal("the language is not written to the file")
	}
}

func TestAppSecIsOffByDefaultAndCheckedOnlyWhenOn(t *testing.T) {
	c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080"}
	if err := c.PostProcess(); err != nil {
		t.Fatal(err)
	}
	if c.AppSecEnabled || c.AppSecURL != "http://127.0.0.1:7422" || c.AppSecTimeout != "500ms" || c.AppSecOnFailure != "allow" {
		t.Fatalf("defaults: %+v", c)
	}
	// Bad values do nothing while the feature is off...
	c.AppSecURL, c.AppSecTimeout, c.AppSecOnFailure = "nope", "soon", "maybe"
	if err := c.Validate(); err != nil {
		t.Fatalf("an unused AppSec setting stopped the plugin: %v", err)
	}
	// ...and are all reported once it is on.
	c.AppSecEnabled = true
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "appsec_url") || !strings.Contains(err.Error(), "appsec_timeout") || !strings.Contains(err.Error(), "appsec_on_failure") {
		t.Fatalf("got %v", err)
	}
	for _, d := range []string{"10ms", "11s"} {
		c.AppSecURL, c.AppSecOnFailure, c.AppSecTimeout = "http://127.0.0.1:7422", "block", d
		if c.Validate() == nil {
			t.Errorf("timeout %s accepted", d)
		}
	}
	c.AppSecTimeout = "250ms"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if st := c.AppSecSettings(); st.Timeout.Milliseconds() != 250 || st.OnFailure != "block" {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(string(c.Render()), "appsec_enabled: true") {
		t.Fatal("not written to the file")
	}
}

func TestAppSecBaselineMustNotBeNegative(t *testing.T) {
	c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080", AppSecEnabled: true, AppSecBaselineBlocked: -1}
	if err := c.PostProcess(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err == nil {
		t.Fatal("a negative baseline was accepted")
	}
	c.AppSecBaselineBlocked, c.AppSecBaselineChecked = 24, 3769
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := string(c.Render()); !strings.Contains(out, "appsec_baseline_blocked: 24") || !strings.Contains(out, "appsec_baseline_checked: 3769") {
		t.Fatalf("not written to config.yaml:\n%s", out)
	}
}

func TestAllowlistSettingIsCleanedValidatedAndWritten(t *testing.T) {
	c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080", Allowlist: []string{" 203.0.113.7 ", "", "home.example.com", "203.0.113.7"}}
	if err := c.PostProcess(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Allowlist, ","); got != "203.0.113.7,home.example.com" {
		t.Fatalf("allowlist = %q", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := string(c.Render()); !strings.Contains(out, "allowlist:\n- 203.0.113.7\n- home.example.com") {
		t.Fatalf("not written to config.yaml:\n%s", out)
	}
	if !strings.Contains(string((&PluginConfig{}).Render()), "allowlist: []") {
		t.Error("the default file lacks an empty allowlist")
	}
	c.Allowlist = append(c.Allowlist, "0.0.0.0/0", "not valid")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "0.0.0.0/0") || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("invalid entries were not reported: %v", err)
	}
	cl := c.Clone()
	cl.Allowlist[0] = "198.51.100.1"
	if c.Allowlist[0] == "198.51.100.1" {
		t.Error("Clone shares the allowlist slice")
	}
}

func TestBlockPageURLIsValidatedAndWritten(t *testing.T) {
	c := &PluginConfig{APIKey: "k", AgentUrl: "http://127.0.0.1:8080", BlockPageURL: "  https://blocked.example.com/  "}
	if err := c.PostProcess(); err != nil {
		t.Fatal(err)
	}
	if c.BlockPageURL != "https://blocked.example.com/" {
		t.Fatalf("not trimmed: %q", c.BlockPageURL)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if out := string(c.Render()); !strings.Contains(out, "block_page_url:") || !strings.Contains(out, "https://blocked.example.com/") {
		t.Fatalf("not written:\n%s", out)
	}
	for _, bad := range []string{"blocked.example.com", "javascript:alert(1)", "https://u:p@example.com/"} {
		c.BlockPageURL = bad
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "block_page_url") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}
