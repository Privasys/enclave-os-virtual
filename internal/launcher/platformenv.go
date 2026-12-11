package launcher

import "strings"

// ConfigureGrantEnv tells an app that this runtime strips and sets
// X-Privasys-Configure-Authorized (the manager's configure gate result). Only
// with it may the app trust that header; a runtime without it passes a
// client's copy through untouched.
const ConfigureGrantEnv = "PRIVASYS_CONFIGURE_GRANT"

// ControlPlaneURLEnv is the control plane's base URL, set by the runtime from
// the image's pinned values, never by the app.
const ControlPlaneURLEnv = "PRIVASYS_CONTROL_PLANE_URL"

// AttestationServersEnv would replace the standard RA-TLS client's built-in
// attestation servers. The runtime sets it empty, whatever the app or its
// image says.
const AttestationServersEnv = "PRIVASYS_ATTESTATION_SERVERS"

// stampPlatformEnv writes the platform facts the runtime itself vouches for
// into env, overwriting whatever is there: nothing from the load request,
// host metadata or the image can set them. A fact the runtime does not have
// is written as an empty value, never left out: the container's environment
// starts from the image's ENV and these values replace it key by key, so a
// missing key would let a value baked into the image through. Readers treat
// an empty value as unset.
func (l *Launcher) stampPlatformEnv(env map[string]string) {
	// The identity provider this fleet trusts, for spend tokens (the app
	// fetches one per signed-in user from <issuer>/spend/token): the image's
	// pinned issuer. An app verifying tokens still allowlists it in code.
	env["PRIVASYS_ISSUER"] = strings.TrimRight(l.cfg.Issuer, "/")
	// The audience the fleet's tokens carry (one per deployment: the test
	// platform's on dev), pinned like the issuer.
	env["PRIVASYS_AUDIENCE"] = l.cfg.Audience
	// The control plane this enclave runs with, checked against the image's
	// pinned values at boot: the standard RA-TLS client fetches its
	// attestation-server token there (GET /api/v1/keyvaults/operated). Empty
	// for an enclave that has no control plane.
	env[ControlPlaneURLEnv] = strings.TrimRight(l.cfg.MgmtURL, "/")
	// The standard RA-TLS client lets an operator's config replace its
	// built-in Privasys attestation servers. An app never names them, and
	// public-platform images have no operator setting for it: always empty,
	// so the client keeps the Privasys list.
	env[AttestationServersEnv] = ""
	// Compiled in: this build strips and sets the configure grant header.
	env[ConfigureGrantEnv] = "1"
}
