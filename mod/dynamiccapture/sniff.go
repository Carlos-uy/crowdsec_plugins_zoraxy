package dynamiccapture

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/appsec"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/clientip"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/stats"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

// Handler holds what the sniff and capture handlers need.
type Handler struct {
	Logger  *logrus.Logger
	Manager *bouncer.Manager
	Pending *Pending
}

// NewHandler creates the handlers for a Manager.
func NewHandler(logger *logrus.Logger, m *bouncer.Manager) *Handler {
	return &Handler{Logger: logger, Manager: m, Pending: NewPending()}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Sniff is what decides whether to accept or skip a request. It is called for each request.
//
// A request is accepted (and then blocked by the capture handler, or denied right here when the
// block mode is "deny") only if its client address has a CrowdSec ban and is not exempt.
// Everything else is skipped so that the next plugin or Zoraxy itself handles it. A problem
// inside the plugin never blocks traffic: the request is skipped and the problem is logged.
func (h *Handler) Sniff(dsfr *plugin.DynamicSniffForwardRequest) (result plugin.SniffResult) {
	m := h.Manager
	host := m.Stats.Host(dsfr.Hostname)
	defer func() {
		m.Metrics.MarkRequestProcessed(host)
		m.Stats.Processed(host)
	}()
	defer func() {
		if r := recover(); r != nil {
			h.Logger.Errorf("unexpected error while checking a request, letting it through: %v", r)
			result = plugin.SniffResultSkip
		}
	}()

	addr, source, err := m.Resolver().Resolve(clientip.Request{
		ClientIP: dsfr.ClientIP, RemoteAddr: dsfr.RemoteAddr, Header: dsfr.Header,
	})
	if err != nil {
		h.Logger.Warnf("could not find the client address (%v) for request %s", err, dsfr.RequestURI)
		return plugin.SniffResultSkip // Skip the request if there is an error
	}

	decision := m.Cache().GetBanAddr(addr)
	if decision == nil {
		h.Logger.Debugf("No decision found for IP: %s (%s)", addr, source)
		// Only when AppSec is switched on: the request has no ban, so ask the WAF about it.
		if c := m.AppSec(); c != nil {
			if res, blocked := h.checkAppSec(c, dsfr, addr, host); blocked {
				return res
			}
		}
		return plugin.SniffResultSkip // Skip the request if there is no decision
	}
	if why := m.Exempt(addr); why != "" {
		h.Logger.Debugf("IP %s has a decision but is exempt (%s)", addr, why)
		return plugin.SniffResultSkip
	}

	h.Logger.Debugf("Decision found for IP: %s (%s)", addr, source)
	h.record(host, addr.String(), decision)

	if m.EffectiveBlockMode() == config.BlockModeDeny {
		return dsfr.Deny(http.StatusForbidden, denyReason(deref(decision.Scenario)))
	}
	h.Pending.Put(dsfr.GetRequestUUID(), BlockInfo{IP: addr.String(), Scenario: deref(decision.Scenario)})
	return plugin.SniffResultAccept // Accept the request to be handled by the Capture handler
}

// checkAppSec asks CrowdSec's AppSec about a request that has no ban. blocked is false when the
// request may go on (allowed, exempt, or AppSec could not answer and appsec_on_failure is allow).
func (h *Handler) checkAppSec(c *appsec.Client, dsfr *plugin.DynamicSniffForwardRequest, addr netip.Addr, host string) (result plugin.SniffResult, blocked bool) {
	m := h.Manager
	if why := m.Exempt(addr); why != "" {
		return plugin.SniffResultSkip, false // an exempt address is never blocked, so there is nothing to ask
	}
	v := c.Check(context.Background(), appsec.Request{
		IP: addr.String(), Method: dsfr.Method, URI: dsfr.RequestURI, Host: dsfr.Host,
		UserAgent: first(dsfr.Header, "User-Agent"), HTTPVersion: dsfr.ProtoMajor*10 + dsfr.ProtoMinor, Header: dsfr.Header,
	})
	if v.Failed {
		h.Logger.Warnf("AppSec could not check %s for host %q: %s", dsfr.RequestURI, dsfr.Hostname, v.Reason)
	}
	if !v.Blocked {
		return plugin.SniffResultSkip, false
	}
	origin := appsec.ScenarioBlocked
	m.Stats.Blocked(stats.Block{IP: addr.String(), Host: host, Scenario: v.Scenario(), Origin: origin})
	m.Metrics.MarkRequestDropped(host, &models.Decision{Origin: &origin})
	if m.EffectiveBlockMode() == config.BlockModeDeny {
		return dsfr.Deny(http.StatusForbidden, denyReason(v.Scenario())), true
	}
	h.Pending.Put(dsfr.GetRequestUUID(), BlockInfo{IP: addr.String(), Scenario: v.Scenario()})
	return plugin.SniffResultAccept, true
}

func first(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func (h *Handler) record(host, ip string, d *models.Decision) {
	h.Manager.Stats.Blocked(stats.Block{
		IP: ip, Host: host, Scenario: deref(d.Scenario), Origin: deref(d.Origin), Decision: deref(d.Value),
	})
	h.Manager.Metrics.MarkRequestDropped(host, d)
}

// denyReason builds the short reason Zoraxy shows in its log: "crowdsec-<scenario>" limited to
// letters, digits, '.', '_' and '-'.
func denyReason(scenario string) string {
	var b strings.Builder
	b.WriteString("crowdsec")
	if scenario != "" {
		b.WriteByte('-')
		for _, r := range scenario {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
				b.WriteRune(r)
			default:
				b.WriteByte('-')
			}
		}
	}
	if s := b.String(); len(s) > 64 {
		return s[:64]
	}
	return b.String()
}
