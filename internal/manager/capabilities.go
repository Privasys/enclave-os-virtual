package manager

// Resource capabilities (P2 of the drive-as-remote-disk plan): the runtime
// brokers a user's consent for a resource an app declared in its manifest.
//
// The app never holds the capability key, never serves the wallet, and never
// learns how the holder was reached. It asks the manager over loopback:
//
//	POST /api/v1/resources/{resource}/request   {subject, retry}
//	GET  /api/v1/resources/{resource}/status?subject=
//	POST /api/v1/resources/sign                 {payload_b64}
//
// and the manager does the rest: it holds a per-app sealed Ed25519 binding
// key, keeps the pending ask, pushes the holder's wallet through the
// control plane with the app's own attested identity, serves the wallet's
// attested fetch of the ask and receives the outcome on the app's hostname:
//
//	GET  /.well-known/privasys/capability-request?nonce=
//	POST /.well-known/privasys/capability-result
//
// The wire shapes are the wallet's (plans/wallet-resource-capabilities.md).
// The push carries only the nonce and the host; everything that matters,
// including the key being authorised, is learned inside the attested channel.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/tdx"
	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
	"github.com/Privasys/enclave-os-virtual/internal/ttlmap"
	"go.uber.org/zap"
)

const (
	capabilityPendingTTL    = 15 * time.Minute
	capabilityRequestPath   = "/.well-known/privasys/capability-request"
	capabilityResultPath    = "/.well-known/privasys/capability-result"
	capabilityPushType      = "capability-request"
	capabilityStatusPending = "pending"
)

// capabilityAsk is the capability as the wallet renders it: a closed kind
// and permission vocabulary, a label (a value the wallet phrases, never a
// sentence) and an opaque request forwarded verbatim to the resource
// service. The request never names an ownership boundary; the resource
// service derives it from the authenticated holder.
type capabilityAsk struct {
	Kind          string          `json:"kind"`
	Permissions   []string        `json:"permissions"`
	ResourceLabel string          `json:"resource_label"`
	Request       json.RawMessage `json:"request"`
	// Options are the declaration's options, verbatim (app_storage: quota,
	// unattended); the wallet phrases them.
	Options map[string]any `json:"options,omitempty"`
}

// capabilityPending is what the wallet fetches over RA-TLS.
type capabilityPending struct {
	Nonce         string `json:"nonce"`
	BindingPubkey string `json:"binding_pubkey"`
	ResourceApp   string `json:"resource_app"`
	// ServiceURL, when set, is where the wallet mints instead of the
	// resource app's own host: the enclave OS itself, for app_storage.
	ServiceURL string        `json:"service_url,omitempty"`
	Capability capabilityAsk `json:"capability"`

	container string
	appID     string
	resource  string
	subject   string
	created   time.Time
}

// capabilityGrant is the outcome the wallet delivered, approved OR denied.
// A denial is kept so the app stops asking; only the user reopens it.
type capabilityGrant struct {
	Resource      string            `json:"resource"`
	CapabilityID  string            `json:"capability_id,omitempty"`
	Status        string            `json:"status"`
	ServiceResult map[string]string `json:"service_result,omitempty"`
	At            time.Time         `json:"at"`
	// Permissions is what the holder approved: the ask's permission set at
	// the time. A declaration that later asks for more (or less) is a new
	// question, not a granted one; see stale.
	Permissions []string `json:"permissions,omitempty"`
	// Kind and Subject are recorded so the app's subjects can be listed and
	// a holder's capabilities found without a second store.
	Kind    string `json:"kind,omitempty"`
	Subject string `json:"subject,omitempty"`

	// Holder folders (holderfolders.go): the folder name, the kernel's
	// identifier of the holder's key, whether the app may work unattended,
	// and then the holder's key WRAPPED under the app's DEK branch. Never the
	// raw key.
	HolderKey  string `json:"holder_key,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	Unattended bool   `json:"unattended,omitempty"`
	WrappedKey string `json:"wrapped_key,omitempty"`
	// NextWrappedKey is the same key under the volume key a rotation is
	// moving to (holderrewrap.go), until that rotation is retired.
	NextWrappedKey string `json:"next_wrapped_key,omitempty"`
}

func (g *capabilityGrant) usable() bool {
	return g != nil && g.Status == "approved" && g.CapabilityID != ""
}

// stale reports a usable grant whose approved permissions are not the ones
// the manifest declares now. An outcome recorded before permissions were
// kept counts as stale: the runtime cannot vouch that what the holder
// approved is what the app now asks, so it asks once more.
func (g *capabilityGrant) stale(decl capabilityDecl) bool {
	return g.usable() && !samePermissions(g.Permissions, decl.Permissions)
}

// samePermissions compares two permission sets as sets (order and case
// carry no meaning in the wallet's vocabulary).
func samePermissions(a, b []string) bool {
	norm := func(in []string) map[string]bool {
		out := map[string]bool{}
		for _, p := range in {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out[p] = true
			}
		}
		return out
	}
	na, nb := norm(a), norm(b)
	if len(na) != len(nb) {
		return false
	}
	for p := range na {
		if !nb[p] {
			return false
		}
	}
	return true
}

func (g *capabilityGrant) denied() bool { return g != nil && g.Status == "denied" }

// capabilityBroker holds the per-app binding keys, the outstanding asks and
// the outcomes. State lives under dir on the enclave's encrypted volume
// (per app id, so a redeploy of the same app keeps its key and its
// grants); an empty dir keeps everything in memory (dev/test).
type capabilityBroker struct {
	mu   sync.Mutex
	dir  string
	log  *zap.Logger
	keys map[string]ed25519.PrivateKey // app id hex -> key
	// pending maps a nonce to its ask. No global cap: each container holds
	// at most maxPendingAsksPerContainer (create refuses past it).
	pending *ttlmap.Map[string, *capabilityPending]
	grants  map[string]*capabilityGrant // grantKey -> outcome
	// settled remembers, for the pending TTL, which outcome consumed a nonce:
	// the wallet mints a holder folder here and then reports the outcome to
	// "the app" on the nonce route, which is this same process. That second
	// call must find the ask settled, not unknown.
	// No cap of its own: each entry is a pending ask settled within the TTL.
	settled *ttlmap.Map[string, *settledAsk] // nonce -> outcome
	// sweepClock is the clock the tables sweep by (tests replace it). Both
	// drop entries older than capabilityPendingTTL, at most once per
	// capabilitySweepInterval; readers check expiry themselves.
	sweepClock func() time.Time
	// pushSlots bounds the wallet pushes (each one a quote and a round trip
	// to the control plane) in flight at once.
	pushSlots chan struct{}
}

const (
	// maxPendingAsksPerContainer bounds the outstanding asks one container
	// may hold; an ask past it is refused until older ones settle or expire.
	maxPendingAsksPerContainer = 256
	// capabilitySweepInterval bounds how often the ask tables are swept.
	capabilitySweepInterval = time.Second
	// maxCapabilityPushes bounds concurrent wallet pushes; past it a push
	// is skipped (the ask stays reachable from the app's UI by nonce).
	maxCapabilityPushes = 16
)

// errTooManyAsks is returned by create when the container's pending asks are
// at their cap.
var errTooManyAsks = errors.New("too many outstanding capability requests")

// settledAsk is what the nonce route can still say about a consumed nonce.
type settledAsk struct {
	container string
	grant     *capabilityGrant
	at        time.Time
}

func newCapabilityBroker(dir string, log *zap.Logger) *capabilityBroker {
	if log == nil {
		log = zap.NewNop()
	}
	b := &capabilityBroker{
		dir:        dir,
		log:        log,
		keys:       map[string]ed25519.PrivateKey{},
		grants:     map[string]*capabilityGrant{},
		sweepClock: time.Now,
		pushSlots:  make(chan struct{}, maxCapabilityPushes),
	}
	now := func() (time.Time, bool) { return b.sweepClock().UTC(), true }
	b.pending = ttlmap.New[string](ttlmap.Options[*capabilityPending]{
		SweepEvery: capabilitySweepInterval,
		Expired:    func(p *capabilityPending, now time.Time) bool { return now.Sub(p.created) > capabilityPendingTTL },
		Now:        now,
	})
	b.settled = ttlmap.New[string](ttlmap.Options[*settledAsk]{
		SweepEvery: capabilitySweepInterval,
		Expired:    func(s *settledAsk, now time.Time) bool { return now.Sub(s.at) > capabilityPendingTTL },
		Now:        now,
	})
	return b
}

// tryPushSlot takes one of the push slots without waiting; release returns it.
func (b *capabilityBroker) tryPushSlot() (release func(), ok bool) {
	select {
	case b.pushSlots <- struct{}{}:
		return func() { <-b.pushSlots }, true
	default:
		return nil, false
	}
}

func (b *capabilityBroker) appDir(appID string) string {
	return filepath.Join(b.dir, appID)
}

func grantKey(appID, resource, subject string) string {
	sum := sha256.Sum256([]byte(appID + "\x00" + resource + "\x00" + subject))
	return hex.EncodeToString(sum[:16])
}

// keyLocked returns the app's binding key, loading or generating and sealing
// it on first use. Replacing a key would silently invalidate every
// capability approved for it, so a malformed file is an error, not a reset.
func (b *capabilityBroker) keyLocked(appID string) (ed25519.PrivateKey, error) {
	if k, ok := b.keys[appID]; ok {
		return k, nil
	}
	if b.dir == "" {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		b.keys[appID] = k
		return k, nil
	}
	path := filepath.Join(b.appDir(appID), "binding-key.bin")
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("capability: sealed key %s is %d bytes, expected %d; refusing to replace it", path, len(raw), ed25519.PrivateKeySize)
		}
		b.keys[appID] = ed25519.PrivateKey(raw)
		return b.keys[appID], nil
	case errors.Is(err, os.ErrNotExist):
		_, k, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path+".tmp", k, 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return nil, err
		}
		b.keys[appID] = k
		b.log.Info("capability binding key generated", zap.String("app_id", appID))
		return k, nil
	default:
		return nil, err
	}
}

// bindingPubkey returns the app's binding public key (standard base64, the
// wallet's encoding), generating the key on first use.
func (b *capabilityBroker) bindingPubkey(appID string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k, err := b.keyLocked(appID)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)), nil
}

// sign signs payload with the app's binding key (the holder-of-key proof an
// app presents to the resource service; served to the app on request).
func (b *capabilityBroker) sign(appID string, payload []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k, err := b.keyLocked(appID)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(k, payload), nil
}

// capabilityRequestFor builds the opaque body the wallet forwards verbatim to
// the resource service.
//
// It carries the declared LABEL and nothing else, under that generic name.
// The runtime does not know what a service will do with it: Drive makes a
// folder called that, a mail connector ignores it, and neither meaning is the
// runtime's to hold, and no product's vocabulary belongs inside every
// enclave on the fleet.
//
// The label comes from the app's measured declaration and is the same string
// the wallet renders, so what the holder approved and what the service is
// asked for cannot drift apart.
//
// Nothing here may name an ownership boundary: no user, no tenant, no account.
// That is the resource service's to derive, and a service that accepts being
// told is one a caller can point at somebody else's data.
func capabilityRequestFor(decl capabilityDecl) map[string]string {
	if decl.Label == "" {
		return map[string]string{}
	}
	return map[string]string{"label": decl.Label}
}

// create registers an ask for one subject and returns it. The nonce is the
// only secret in the flow before the wallet's attested fetch.
func (b *capabilityBroker) create(container, appID, resourceApp, subject string, decl capabilityDecl) (*capabilityPending, error) {
	if subject == "" {
		return nil, errors.New("no acting subject")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	req, err := json.Marshal(capabilityRequestFor(decl))
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k, err := b.keyLocked(appID)
	if err != nil {
		return nil, err
	}
	b.sweepLocked()
	n := 0
	for _, q := range b.pending.All() {
		if q.container == container {
			n++
		}
	}
	if n >= maxPendingAsksPerContainer {
		return nil, errTooManyAsks
	}
	p := &capabilityPending{
		Nonce:         base64.RawURLEncoding.EncodeToString(raw),
		BindingPubkey: base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)),
		ResourceApp:   resourceApp,
		Capability: capabilityAsk{
			Kind:          decl.Kind,
			Permissions:   append([]string(nil), decl.Permissions...),
			ResourceLabel: decl.Label,
			Request:       req,
			Options:       decl.Options,
		},
		container: container,
		appID:     appID,
		resource:  decl.Name,
		subject:   subject,
		created:   time.Now().UTC(),
	}
	b.pending.Put(p.Nonce, p)
	return p, nil
}

// get returns an unexpired ask by nonce.
func (b *capabilityBroker) get(nonce string) (*capabilityPending, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	p, ok := b.pending.Get(nonce)
	if ok && time.Since(p.created) > capabilityPendingTTL {
		return nil, false
	}
	return p, ok
}

// sweepLocked drops expired asks and outcomes when a sweep is due. Readers
// still check expiry themselves (an entry may outlive its TTL by up to one
// interval).
func (b *capabilityBroker) sweepLocked() {
	b.pending.Sweep()
	b.settled.Sweep()
}

// settledBy returns the outcome that consumed nonce, when it was settled
// within the pending TTL and for this container.
func (b *capabilityBroker) settledBy(nonce, container string) (*capabilityGrant, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	s, ok := b.settled.Get(nonce)
	if !ok || s.container != container || time.Since(s.at) > capabilityPendingTTL {
		return nil, false
	}
	return s.grant, true
}

// resolve records the outcome and consumes the nonce (single use: a replayed
// outcome must not overwrite a later, narrower one).
func (b *capabilityBroker) resolve(nonce, status, capabilityID string, result map[string]string) (*capabilityPending, *capabilityGrant, error) {
	b.mu.Lock()
	p, ok := b.pending.Get(nonce)
	if !ok || time.Since(p.created) > capabilityPendingTTL {
		b.mu.Unlock()
		return nil, nil, errors.New("unknown or expired capability request")
	}
	b.pending.Delete(nonce)
	g := &capabilityGrant{
		Resource:      p.resource,
		CapabilityID:  capabilityID,
		Status:        status,
		ServiceResult: result,
		At:            time.Now().UTC(),
		Permissions:   append([]string(nil), p.Capability.Permissions...),
		Kind:          p.Capability.Kind,
		Subject:       p.subject,
	}
	key := grantKey(p.appID, p.resource, p.subject)
	b.grants[key] = g
	b.settled.Put(nonce, &settledAsk{container: p.container, grant: g, at: g.At})
	b.mu.Unlock()
	if err := b.persist(p.appID, key, g); err != nil {
		// The outcome holds for this process either way; failing the wallet's
		// delivery would tell the holder their decision was lost when it was not.
		b.log.Warn("capability outcome not persisted (holds for this run)", zap.String("app_id", p.appID), zap.Error(err))
	}
	return p, g, nil
}

// granted returns the recorded outcome for (app, resource, subject), if any.
func (b *capabilityBroker) granted(appID, resource, subject string) *capabilityGrant {
	if subject == "" {
		return nil
	}
	key := grantKey(appID, resource, subject)
	b.mu.Lock()
	defer b.mu.Unlock()
	if g, ok := b.grants[key]; ok {
		return g
	}
	if b.dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(b.appDir(appID), "grants", key+".json"))
	if err != nil {
		return nil
	}
	var g capabilityGrant
	if json.Unmarshal(raw, &g) != nil {
		return nil
	}
	b.grants[key] = &g
	return &g
}

func (b *capabilityBroker) persist(appID, key string, g *capabilityGrant) error {
	if b.dir == "" {
		return nil
	}
	path := filepath.Join(b.appDir(appID), "grants", key+".json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// capabilityDecl is the manifest declaration the broker acts on (mirrors
// launcher.ResourceDecl without importing it into the wire types).
type capabilityDecl struct {
	Kind        string
	Name        string
	Label       string
	Permissions []string
	// ResourceApp is stamped by the control plane; see resourceAppFor.
	ResourceApp string
	// Options are the declaration's options, verbatim.
	Options map[string]any
}

// ---- App-facing loopback endpoints -------------------------------------

// resourceDecl finds the calling container's declaration for {resource}.
func (s *Server) resourceDecl(container, resource string) (capabilityDecl, bool) {
	for _, d := range s.launcher.ContainerResourceDecls(container) {
		if d.Name == resource {
			label := d.Label
			if label == "" {
				label = d.Name
			}
			return capabilityDecl{Kind: d.Kind, Name: d.Name, Label: label, Permissions: d.Permissions, ResourceApp: d.ResourceApp, Options: d.Options}, true
		}
	}
	return capabilityDecl{}, false
}

// resourceAppFor names the resource service for a declared resource, by
// IDENTITY (the wallet resolves it; a URL in the payload would let an app
// point the holder anywhere).
//
// The runtime does not decide this and deliberately knows no product: the
// CONTROL PLANE stamps the app id onto the declaration it forwards at deploy.
// A table of connector app ids compiled in here would make shipping a
// connector a runtime release, and would put "which product serves mail" in
// an operating system, which is the wrong layer for it.
//
// An unresolved kind returns "" and the caller refuses the ask, so a fleet
// with no service for a kind cannot be talked into consenting to one.
func (s *Server) resourceAppFor(decl capabilityDecl) string {
	if decl.Kind == launcher.AppStorageKind {
		return resourceAppSelf
	}
	return decl.ResourceApp
}

// handleResourceRequest starts (or reports) an ask for the calling
// container: POST /api/v1/resources/{resource}/request {subject, retry}.
func (s *Server) handleResourceRequest(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	resource := r.PathValue("resource")
	decl, ok := s.resourceDecl(name, resource)
	if !ok {
		s.jsonError(w, http.StatusNotFound, "resource not declared in the app manifest")
		return
	}
	var body struct {
		Subject string `json:"subject"`
		Retry   bool   `json:"retry"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&body); err != nil || body.Subject == "" {
		s.jsonError(w, http.StatusBadRequest, "subject is required")
		return
	}
	appID := s.launcher.ContainerFreezeState(name).AppID
	if appID == "" {
		s.jsonError(w, http.StatusServiceUnavailable, "container has no platform app id")
		return
	}
	resourceApp := s.resourceAppFor(decl)
	if resourceApp == "" {
		s.jsonError(w, http.StatusNotImplemented, "no resource service for kind "+decl.Kind)
		return
	}
	if resourceApp == resourceAppSelf {
		resourceApp = appID
	}
	if g := s.caps.granted(appID, resource, body.Subject); g != nil {
		switch {
		case g.usable() && !body.Retry && !g.stale(decl):
			s.writeJSON(w, http.StatusOK, map[string]any{
				"status": "already_granted", "capability_id": g.CapabilityID,
				"service_result": g.ServiceResult, "at": g.At,
			})
			return
		case g.usable():
			// Ask afresh: the holder is reconnecting (a revoke made in the
			// resource service is invisible here, so retry is how they say
			// so) or the manifest now declares other permissions than the
			// ones approved. The recorded outcome stands until the new one
			// lands, so a holder who ignores the ask loses nothing.
			s.log.Info("capability re-ask",
				zap.String("container", name), zap.String("resource", resource),
				zap.Bool("retry", body.Retry), zap.Strings("approved", g.Permissions),
				zap.Strings("declared", decl.Permissions))
		case g.denied() && !body.Retry:
			// A refusal stands until the user reopens it: retry is the user
			// changing their mind, never the app trying again.
			s.writeJSON(w, http.StatusOK, map[string]any{"status": "declined", "at": g.At})
			return
		}
	}
	p, err := s.caps.create(name, appID, resourceApp, body.Subject, decl)
	if errors.Is(err, errTooManyAsks) {
		w.Header().Set("Retry-After", "60")
		s.jsonError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		s.log.Warn("capability request failed", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusInternalServerError, "could not create the capability request")
		return
	}
	host := s.launcher.ContainerHostname(name)
	if decl.Kind == launcher.AppStorageKind {
		p.ServiceURL = "https://" + host + holderCapabilitiesPath
	}
	s.startCapabilityPush(name, body.Subject, p.Nonce, host)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"status": capabilityStatusPending, "nonce": p.Nonce, "app_host": host,
	})
}

// handleResourceStatus: GET /api/v1/resources/{resource}/status?subject=
func (s *Server) handleResourceStatus(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	resource := r.PathValue("resource")
	decl, ok := s.resourceDecl(name, resource)
	if !ok {
		s.jsonError(w, http.StatusNotFound, "resource not declared in the app manifest")
		return
	}
	appID := s.launcher.ContainerFreezeState(name).AppID
	g := s.caps.granted(appID, resource, r.URL.Query().Get("subject"))
	out := map[string]any{
		"persistent":   g.usable(),
		"declined":     g.denied(),
		"kind":         decl.Kind,
		"permissions":  decl.Permissions,
		"label":        decl.Label,
		"resource_app": s.resourceAppFor(decl),
	}
	if g.usable() {
		out["capability_id"] = g.CapabilityID
		out["service_result"] = g.ServiceResult
		// stale: approved under other permissions than the manifest now
		// declares (or under permissions the runtime did not yet record).
		// The app should ask again; the grant keeps working meanwhile.
		out["stale"] = g.stale(decl)
		out["granted_permissions"] = g.Permissions
	}
	s.writeJSON(w, http.StatusOK, out)
}

// handleResourceSign returns the app's holder-of-key proof over a payload:
// POST /api/v1/resources/sign {payload_b64} -> {signature_b64, pubkey_b64}.
// The key never leaves the manager; the app asks for each proof.
func (s *Server) handleResourceSign(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	if len(s.launcher.ContainerResourceDecls(name)) == 0 {
		s.jsonError(w, http.StatusNotFound, "app declares no resources")
		return
	}
	var body struct {
		PayloadB64 string `json:"payload_b64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		s.jsonError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	payload, err := base64.StdEncoding.DecodeString(body.PayloadB64)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "payload_b64 must be standard base64")
		return
	}
	appID := s.launcher.ContainerFreezeState(name).AppID
	sig, err := s.caps.sign(appID, payload)
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "signing failed")
		return
	}
	pub, _ := s.caps.bindingPubkey(appID)
	s.writeJSON(w, http.StatusOK, map[string]string{
		"signature_b64": base64.StdEncoding.EncodeToString(sig),
		"pubkey_b64":    pub,
	})
}

// ---- Wallet-facing endpoints on the app's hostname ----------------------

// serveCapabilityWellKnown answers the wallet on an app host. Only asks
// created for THIS container are visible on its hostname.
func (s *Server) serveCapabilityWellKnown(w http.ResponseWriter, r *http.Request, container string) {
	switch {
	case r.URL.Path == capabilityRequestPath && r.Method == http.MethodGet:
		p, ok := s.caps.get(r.URL.Query().Get("nonce"))
		if !ok || p.container != container {
			// Unknown and expired are deliberately indistinguishable.
			s.jsonError(w, http.StatusNotFound, "no such capability request")
			return
		}
		s.writeJSON(w, http.StatusOK, p)
	case r.URL.Path == capabilityResultPath && r.Method == http.MethodPost:
		var body struct {
			Nonce         string            `json:"nonce"`
			Status        string            `json:"status"`
			CapabilityID  string            `json:"capability_id"`
			ServiceResult map[string]string `json:"service_result"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
			s.jsonError(w, http.StatusBadRequest, "invalid body")
			return
		}
		if body.Status != "approved" && body.Status != "denied" {
			s.jsonError(w, http.StatusBadRequest, "status must be approved or denied")
			return
		}
		// The nonce is the authorisation: this route carries no holder
		// credential by design. A forged result can only point the app at
		// coordinates bound to a key it does not hold, which fails on first
		// use; so it costs a failed call and a log line, not access.
		p, ok := s.caps.get(body.Nonce)
		if !ok || p.container != container {
			// A holder folder is minted at this enclave OS (holderfolders.go),
			// which settles the ask; the wallet then tells "the app" as it
			// does for every kind, and the app's host is this process. The
			// outcome was recorded, and the wallet must hear that rather
			// than "unknown", or it reports to the holder a grant that stands
			// as one that failed.
			if g, settled := s.caps.settledBy(body.Nonce, container); settled {
				if g.Status == body.Status && (body.CapabilityID == "" || body.CapabilityID == g.CapabilityID) {
					s.writeJSON(w, http.StatusOK, map[string]string{"status": g.Status})
					return
				}
				s.jsonError(w, http.StatusConflict, "this request was already settled otherwise")
				return
			}
			s.jsonError(w, http.StatusNotFound, "unknown or expired capability request")
			return
		}
		// A holder folder without its key is not approved: the approval IS
		// the mint, with the holder's key, on the holder-authenticated route.
		// A bare "approved" here would record consent no folder can honour.
		if p.Capability.Kind == launcher.AppStorageKind && body.Status == "approved" {
			s.jsonError(w, http.StatusConflict, "a holder folder is approved by minting at "+holderCapabilitiesPath+", with the holder's key")
			return
		}
		// A refusal replaces a record that may hold a key: never while a
		// rotation writes the records again (holderrewrap.go).
		s.holderKeys.RLock()
		p, g, err := s.caps.resolve(body.Nonce, body.Status, body.CapabilityID, body.ServiceResult)
		s.holderKeys.RUnlock()
		if err != nil {
			s.jsonError(w, http.StatusNotFound, err.Error())
			return
		}
		s.log.Info("capability outcome recorded",
			zap.String("container", p.container), zap.String("resource", p.resource),
			zap.String("status", g.Status), zap.String("capability_id", g.CapabilityID))
		// The app follows the event stream for this (holderfolders.go): an
		// outcome it only learns of by reading the status is a poll.
		s.events.emit(p.container, resourceEvent{Type: "capability." + g.Status, Resource: p.resource, Subject: p.subject, CapabilityID: g.CapabilityID})
		s.writeJSON(w, http.StatusOK, map[string]string{"status": g.Status})
	default:
		s.jsonError(w, http.StatusNotFound, "not found")
	}
}

// ---- Push through the control plane -------------------------------------

// startCapabilityPush runs pushCapabilityRequest in the background when a
// push slot is free, and otherwise skips it: the push is best effort and the
// ask stays reachable from the app's UI by nonce.
func (s *Server) startCapabilityPush(container, subject, nonce, host string) {
	release, ok := s.caps.tryPushSlot()
	if !ok {
		s.log.Warn("capability push skipped: too many in flight; the ask stays reachable by nonce",
			zap.String("container", container))
		return
	}
	go func() {
		defer release()
		s.pushCapabilityRequest(container, subject, nonce, host)
	}()
}

// pushCapabilityRequest asks the control plane to push the holder's wallet,
// authenticated with the app's own attested identity (the same triple an
// app presents itself: leaf, fresh challenge, quote committing to both).
// Best effort: the ask is also reachable from the app's UI by nonce + host.
func (s *Server) pushCapabilityRequest(container, subject, nonce, host string) {
	if s.cfg.MgmtBaseURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	leafB64, chB64, evB64, err := s.headerIdentity(container)
	if err != nil {
		s.log.Warn("capability push: identity", zap.String("container", container), zap.Error(err))
		return
	}
	body, _ := json.Marshal(map[string]any{
		"sub":     subject,
		"type":    capabilityPushType,
		"payload": map[string]string{"nonce": nonce, "app_host": host},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(s.cfg.MgmtBaseURL, "/")+"/api/v1/notify", strings.NewReader(string(body)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Privasys-App-Identity", leafB64)
	req.Header.Set("X-Privasys-App-Challenge", chB64)
	req.Header.Set("X-Privasys-App-Evidence", evB64)
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		s.log.Warn("capability push failed", zap.String("container", container), zap.Error(err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		s.log.Warn("capability push refused", zap.String("container", container),
			zap.Int("status", resp.StatusCode), zap.String("body", strings.TrimSpace(string(b))))
		return
	}
	s.log.Info("capability request pushed", zap.String("container", container), zap.String("host", host))
}

// headerIdentity mints the container's attested app identity for one
// control-plane call: leaf DER, a fresh challenge (8 bytes unix seconds ||
// 24 random) and a quote over ClientReportData(SPKI, challenge,
// HeaderIdentityHctx). Mirrors ra-tls-clients' HeaderEvidence.
func (s *Server) headerIdentity(container string) (leafB64, challengeB64, evidenceB64 string, err error) {
	certPEM, _, err := s.launcher.MintIdentity(container)
	if err != nil {
		return "", "", "", err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", "", "", errors.New("minted identity is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", "", err
	}
	// The challenge carries the time it was made, which the verifier checks
	// for freshness: stamp it with trusted time, never the host clock.
	issued, err := trustedtime.Now()
	if err != nil {
		return "", "", "", err
	}
	challenge := make([]byte, ratls.ContextLen)
	binary.BigEndian.PutUint64(challenge[:8], uint64(issued.Unix()))
	if _, err := rand.Read(challenge[8:]); err != nil {
		return "", "", "", err
	}
	rd := ratls.ClientReportData(leaf.RawSubjectPublicKeyInfo, challenge, ratls.HeaderIdentityHctx[:], nil)
	var rd64 [64]byte
	copy(rd64[:], rd)
	quote, err := tdx.GetQuote(rd64)
	if err != nil {
		return "", "", "", err
	}
	return base64.StdEncoding.EncodeToString(block.Bytes),
		base64.StdEncoding.EncodeToString(challenge),
		base64.StdEncoding.EncodeToString(quote), nil
}

// resourceAppSelf marks a kind the enclave OS serves itself (app_storage):
// the resource app is the calling app's own id.
const resourceAppSelf = "self"

// resolveHolder records an app_storage approval: the outcome plus the
// holder folder's name, the kernel's key identifier and, when the app works
// unattended, the holder's key wrapped under the app's DEK branch.
func (b *capabilityBroker) resolveHolder(nonce, capabilityID string, result map[string]string, holderKey, keyID, wrapped, nextWrapped string, unattended bool) (*capabilityPending, *capabilityGrant, error) {
	p, g, err := b.resolve(nonce, "approved", capabilityID, result)
	if err != nil {
		return nil, nil, err
	}
	b.mu.Lock()
	g.HolderKey = holderKey
	g.KeyID = keyID
	g.WrappedKey = wrapped
	g.NextWrappedKey = nextWrapped
	g.Unattended = unattended
	key := grantKey(p.appID, p.resource, p.subject)
	b.mu.Unlock()
	if err := b.persist(p.appID, key, g); err != nil {
		b.log.Warn("holder outcome not persisted (holds for this run)", zap.String("app_id", p.appID), zap.Error(err))
	}
	return p, g, nil
}

// grantsFor lists every recorded outcome of an app, from memory and from
// the volume.
func (b *capabilityBroker) grantsFor(appID string) []*capabilityGrant {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	var out []*capabilityGrant
	if b.dir != "" {
		entries, _ := os.ReadDir(filepath.Join(b.appDir(appID), "grants"))
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			key := strings.TrimSuffix(e.Name(), ".json")
			if g, ok := b.grants[key]; ok {
				out = append(out, g)
				seen[key] = true
				continue
			}
			raw, err := os.ReadFile(filepath.Join(b.appDir(appID), "grants", e.Name()))
			if err != nil {
				continue
			}
			var g capabilityGrant
			if json.Unmarshal(raw, &g) != nil {
				continue
			}
			b.grants[key] = &g
			out = append(out, &g)
			seen[key] = true
		}
	}
	for key, g := range b.grants {
		if seen[key] {
			continue
		}
		// In-memory only (no dir): every grant belongs to some app; keep the
		// ones whose key matches this app's records by re-deriving it.
		if g.Subject != "" && grantKey(appID, g.Resource, g.Subject) == key {
			out = append(out, g)
		}
	}
	return out
}

// byCapabilityID finds an app's recorded outcome by the id the wallet holds.
func (b *capabilityBroker) byCapabilityID(appID, capabilityID string) (string, *capabilityGrant) {
	if capabilityID == "" {
		return "", nil
	}
	for _, g := range b.grantsFor(appID) {
		if g.CapabilityID == capabilityID && g.Subject != "" {
			return grantKey(appID, g.Resource, g.Subject), g
		}
	}
	return "", nil
}

// revoke marks an outcome revoked and drops what must not outlive it: the
// wrapped key. The record stays (status "revoked") so the app's status
// route says so rather than "unknown", until the holder approves again.
func (b *capabilityBroker) revoke(appID, key string) {
	b.mu.Lock()
	g, ok := b.grants[key]
	if !ok {
		b.mu.Unlock()
		return
	}
	g.Status = "revoked"
	g.WrappedKey = ""
	g.NextWrappedKey = ""
	g.KeyID = ""
	g.At = time.Now().UTC()
	b.mu.Unlock()
	if err := b.persist(appID, key, g); err != nil {
		b.log.Warn("revoke not persisted (holds for this run)", zap.String("app_id", appID), zap.Error(err))
	}
}

// pendingFor returns the unexpired ask already outstanding for (container,
// resource, subject), so a caller that asks again while the holder has not
// answered gets the same nonce and no second push.
func (b *capabilityBroker) pendingFor(container, resource, subject string) (*capabilityPending, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked()
	cut := time.Now().UTC().Add(-capabilityPendingTTL)
	for _, p := range b.pending.All() {
		if p.container == container && p.resource == resource && p.subject == subject && !p.created.Before(cut) {
			return p, true
		}
	}
	return nil, false
}
