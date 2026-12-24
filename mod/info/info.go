package info

const (
	PLUGIN_ID             = "com.carlosuy.zoraxycrowdsecbouncerplus"
	PLUGIN_NAME           = "Crowdsec Bouncer Plus for Zoraxy"
	PLUGIN_AUTHOR         = "Anthony Rubick (fork: Carlos-uy)"
	PLUGIN_AUTHOR_CONTACT = "https://github.com/AnthonyMichaelTDM"
	PLUGIN_DESCRIPTION    = "PLUS (enhanced edition, installs alongside the stable one). Crowdsec bouncer for Zoraxy that makes better use of CrowdSec: live insights from its metrics, optional AppSec (WAF) checks, trusted client-IP resolution, allowlist, persistent statistics and a customizable block page."
	PLUGIN_URL            = "https://github.com/Carlos-uy/crowdsec_plugins_zoraxy"
	// PLUGIN_REPO is where releases are published (used by the update check).
	PLUGIN_REPO             = "Carlos-uy/crowdsec_plugins_zoraxy"
	UI_PATH                 = "/"
	WEB_ROOT                = "/www"
	API_PATH                = "/api"
	DYNAMIC_CAPTURE_INGRESS = "/d_capture"
	DYNAMIC_CAPTURE_SNIFF   = "/d_sniff"
	CONFIGURATION_FILE      = "./config.yaml"
	BOUNCER_TYPE            = "zoraxy-crowdsec-bouncer-plus"

	VERSION_MAJOR  = 1
	VERSION_MINOR  = 10
	VERSION_PATCH  = 0
	VERSION_STRING = "v1.10.0"

	// BOUNCER_USER_AGENT must use the name/version format expected by CrowdSec's LAPI.
	BOUNCER_USER_AGENT = BOUNCER_TYPE + "/" + VERSION_STRING
)
