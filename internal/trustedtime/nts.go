package trustedtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/beevik/ntp"
	"github.com/beevik/nts"

	"github.com/Privasys/enclave-os-virtual/internal/roots"
)

const (
	// maxRTT rejects NTP replies slower than this. The round trip is measured
	// with Go's monotonic clock, which the guest kernel keeps from the TSC on
	// TDX: the host cannot change it. A host that holds a reply for X seconds
	// could otherwise roll its clock back by X to match it.
	maxRTT = 2 * time.Second

	// agreement is how close two servers must be to count as agreeing.
	agreement = 2 * time.Second

	// keTimeout bounds the NTS key exchange (TCP + TLS 1.3).
	keTimeout = 5 * time.Second
)

// Sample is one NTS quorum result: the estimated true time at the moment the
// quorum returned, and the servers that agreed on it.
type Sample struct {
	Time    time.Time
	Servers []string // the agreeing majority
	Asked   []string // every server asked in the round
}

// NTSSource fetches the time from NTS servers. floor is the lower bound
// server certificates are checked against (the host clock is what is in
// question, so it cannot be used for that).
type NTSSource interface {
	Quorum(ctx context.Context, floor time.Time) (Sample, error)
}

// reading is one server's answer: its estimated time at the monotonic instant
// the reply was received.
type reading struct {
	server string
	est    time.Time // wall time, no monotonic reading
	recv   time.Time // local monotonic instant of receipt
}

// now projects the reading to the current monotonic instant.
func (r reading) now() time.Time { return r.est.Add(time.Since(r.recv)) }

// NTSQuorum queries the pinned NTS servers. Two picked at random are asked
// first; while their replies give no majority (a failure or a disagreement),
// one more is asked at a time, up to maxQuorumServers distinct servers in a
// round, all from the in-enclave shuffle and all within the round's one
// deadline. A round succeeds only when the agreeing cluster (replies within
// the agreement window of each other) has at least two members and is a
// strict majority of all the replies received.
//
// Threat note: the host can block any server, so escalation lets it skip
// honest servers until the picks run out. That helps an attacker only if it
// also runs two of the pinned operators, each with a valid certificate for
// its pinned name; the list is one entry per operator and compiled into the
// measured manager for that reason (Security, 2026-12-17).
type NTSQuorum struct {
	servers []string
	query   func(ctx context.Context, server string, floor time.Time) (reading, error)
}

// maxQuorumServers bounds the servers asked in one round.
const maxQuorumServers = 5

// NewNTSQuorum returns a quorum over the compiled server list.
func NewNTSQuorum() *NTSQuorum {
	return &NTSQuorum{servers: NTSServers[:], query: queryNTS}
}

// QuorumError is a round that found no majority. It names the servers asked
// and those that failed, so the next outage shows what is failing.
type QuorumError struct {
	Reason string
	Asked  []string
	Failed []string
	Errs   []string
}

func (e *QuorumError) Error() string {
	return fmt.Sprintf("nts: %s (asked %s; failed %s): %s", e.Reason,
		strings.Join(e.Asked, ", "), strings.Join(e.Failed, ", "), strings.Join(e.Errs, "; "))
}

// Quorum implements NTSSource.
func (q *NTSQuorum) Quorum(ctx context.Context, floor time.Time) (Sample, error) {
	if len(q.servers) < 3 {
		return Sample{}, errors.New("nts: fewer than three servers pinned")
	}
	order := rand.Perm(len(q.servers))
	limit := min(maxQuorumServers, len(q.servers))

	type result struct {
		server string
		r      reading
		err    error
	}
	// Buffered for every server a round may ask, so a query still running
	// when the deadline passes can finish without blocking; its result is
	// dropped.
	ch := make(chan result, limit)
	var asked []string
	start := func() {
		s := q.servers[order[len(asked)]]
		asked = append(asked, s)
		go func() {
			r, err := q.query(ctx, s, floor)
			ch <- result{s, r, err}
		}()
	}
	var ok []reading
	var errs []string
	failed := map[string]bool{}
	// collect waits for n results or the deadline, whichever comes first:
	// the quorum as a whole never outlives ctx, whatever a server (or the
	// host holding its packets) does.
	collect := func(n int) {
		for i := 0; i < n; i++ {
			select {
			case res := <-ch:
				if res.err != nil {
					failed[res.server] = true
					errs = append(errs, res.err.Error())
					continue
				}
				ok = append(ok, res.r)
			case <-ctx.Done():
				errs = append(errs, "deadline: "+ctx.Err().Error())
				return
			}
		}
	}
	start()
	start()
	collect(2)
	for {
		if s, found := majority(ok); found {
			s.Asked = slices.Clone(asked)
			return s, nil
		}
		if len(asked) >= limit || ctx.Err() != nil {
			break
		}
		// No majority yet: one more server decides, if time is left.
		start()
		collect(1)
	}
	// Servers asked that neither answered nor failed in time count as failed.
	answered := map[string]bool{}
	for _, r := range ok {
		answered[r.server] = true
	}
	var down []string
	for _, s := range asked {
		if failed[s] || !answered[s] {
			down = append(down, s)
		}
	}
	reason := fmt.Sprintf("no majority among %d replies within %s", len(ok), agreement)
	if len(ok) < 2 {
		reason = fmt.Sprintf("too few replies (%d of %d)", len(ok), len(asked))
	}
	return Sample{}, &QuorumError{Reason: reason, Asked: asked, Failed: down, Errs: errs}
}

// majority finds the largest cluster of readings that fit within the
// agreement window and returns it only when it has at least two members and
// is a strict majority of all the readings: two agreeing replies against
// three that agree with each other are a minority, and two against two is a
// tie, both refused. The cluster's earliest reading is returned, projected to
// now, because the result may raise the floor, which must never overshoot
// real time.
func majority(rs []reading) (Sample, bool) {
	type proj struct {
		t      time.Time
		server string
	}
	ps := make([]proj, len(rs))
	for i, r := range rs {
		ps[i] = proj{r.now(), r.server}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].t.Before(ps[j].t) })
	best, size := -1, 0
	for i := range ps {
		n := 1
		for j := i + 1; j < len(ps) && ps[j].t.Sub(ps[i].t) <= agreement; j++ {
			n++
		}
		if n > size {
			best, size = i, n
		}
	}
	if best < 0 || size < 2 || 2*size <= len(ps) {
		return Sample{}, false
	}
	servers := make([]string, 0, size)
	for _, p := range ps[best : best+size] {
		servers = append(servers, p.server)
	}
	return Sample{Time: ps[best].t.UTC().Round(0), Servers: servers}, true
}

// queryNTS runs one NTS key exchange and one authenticated NTP query.
func queryNTS(ctx context.Context, server string, floor time.Time) (reading, error) {
	var d net.Dialer
	opt := &nts.SessionOptions{
		TLSConfig: floorTLSConfig(server, floor),
		Timeout:   within(ctx, keTimeout),
		Dialer: func(network, addr string, cfg *tls.Config) (*tls.Conn, error) {
			dctx, cancel := context.WithTimeout(ctx, keTimeout)
			defer cancel()
			conn, err := (&tls.Dialer{NetDialer: &d, Config: cfg}).DialContext(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			return conn.(*tls.Conn), nil
		},
		// Resolve the NTP server named by the key exchange now, so the
		// timed query below does not include a DNS lookup.
		Resolver: func(addr string) string {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || net.ParseIP(host) != nil {
				return addr
			}
			rctx, cancel := context.WithTimeout(ctx, keTimeout)
			defer cancel()
			ips, err := net.DefaultResolver.LookupIPAddr(rctx, host)
			if err != nil || len(ips) == 0 {
				return addr
			}
			return net.JoinHostPort(ips[0].IP.String(), port)
		},
	}
	sess, err := nts.NewSessionWithOptions(server, opt)
	if err != nil {
		return reading{}, fmt.Errorf("%s: key exchange: %w", server, err)
	}
	if err := ctx.Err(); err != nil {
		return reading{}, err
	}
	start := time.Now()
	resp, err := sess.QueryWithOptions(&ntp.QueryOptions{Timeout: within(ctx, maxRTT)})
	recv := time.Now()
	if err != nil {
		return reading{}, fmt.Errorf("%s: query: %w", server, err)
	}
	rtt := recv.Sub(start) // monotonic
	if rtt > maxRTT {
		return reading{}, fmt.Errorf("%s: reply took %s (limit %s)", server, rtt, maxRTT)
	}
	if err := resp.Validate(); err != nil {
		return reading{}, fmt.Errorf("%s: invalid reply: %w", server, err)
	}
	// The server stamped its transmit time about half a round trip ago.
	return reading{server: server, est: resp.Time.UTC().Add(rtt / 2), recv: recv}, nil
}

// floorTLSConfig verifies the NTS-KE server certificate against the floor,
// never the host clock (the host clock is what is in question).
//
// The floor is a lower bound on real time, so it proves a certificate that
// expired before it is expired, but it cannot prove a certificate is already
// valid: NotBefore is checked against the later of the floor and the chain's
// own NotBefore dates. Accepting a certificate "from the future" needs a CA
// to have issued it, which is what the chain check is for; accepting an
// expired one (whose key may have leaked since) is what a rolled-back clock
// would buy, and the floor refuses it.
func floorTLSConfig(server string, floor time.Time) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         server,
		InsecureSkipVerify: true, // replaced by VerifyConnection below
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyAgainstFloor(cs.PeerCertificates, server, floor, roots.MustPool())
		},
	}
}

// verifyAgainstFloor checks a presented chain for host with the floor as the
// clock. roots nil means the system roots.
func verifyAgainstFloor(certs []*x509.Certificate, host string, floor time.Time, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("nts: server presented no certificate")
	}
	at := floor
	for _, c := range certs {
		if c.NotAfter.Before(floor) {
			return fmt.Errorf("nts: certificate %q expired %s, before the trusted floor %s",
				c.Subject.CommonName, c.NotAfter.UTC().Format(time.RFC3339), floor.UTC().Format(time.RFC3339))
		}
		if c.NotBefore.After(at) {
			at = c.NotBefore
		}
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("nts: certificate of %s: %w", host, err)
	}
	return nil
}

// within returns d, shortened to what is left before ctx's deadline, so no
// single network step outlives the quorum's budget.
func within(ctx context.Context, d time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < d {
			if left <= 0 {
				return time.Millisecond
			}
			return left
		}
	}
	return d
}
