// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"encoding/base64"
	"time"
)

// After a clear 401 the SDK makes a new session and sends its request again.
// Whoever carries the traffic can invent that 401, keep the first copy, and
// deliver both. So the second copy names the first, and the relay runs one.

// endedSessionKeep is how long an expired session's record is kept: without
// it, a resend held until the first session expired would find nothing.
const endedSessionKeep = 30 * time.Minute

// sessionOwner is who a session is for: the app host and the subject.
type sessionOwner struct{ host, sub string }

func (s *Session) owner() sessionOwner { return sessionOwner{s.Host, s.Sub} }

// endedSession is what an expired session leaves: no keys, only whose it was
// and which counters it accepted.
type endedSession struct {
	id     string
	owner  sessionOwner
	window *counterWindow
	until  time.Time
}

// endedSessions keeps the records, oldest first. Only a session with a subject
// leaves one, so a stranger's anonymous sessions cannot push records out.
type endedSessions struct {
	byID  map[string]*endedSession
	order []*endedSession
}

func (e *endedSessions) add(id string, s *Session, now time.Time, limit int) {
	if e.byID == nil {
		e.byID = make(map[string]*endedSession)
	}
	e.drop(now, limit-1)
	rec := &endedSession{id: id, owner: s.owner(), window: s.window, until: now.Add(endedSessionKeep)}
	e.byID[id] = rec
	e.order = append(e.order, rec)
}

// drop removes the records whose time is over, and the oldest above limit.
func (e *endedSessions) drop(now time.Time, limit int) {
	for len(e.order) > 0 && (len(e.order) > limit || now.After(e.order[0].until)) {
		old := e.order[0]
		e.order[0] = nil
		e.order = e.order[1:]
		if e.byID[old.id] == old {
			delete(e.byID, old.id)
		}
	}
}

// claimResendLocked decides whether a request that names an earlier copy of
// itself may run, and marks that copy as received. The earlier session is not
// extended. Caller holds m.mu and has accepted the request itself.
func (m *Manager) claimResendLocked(sess *Session, resend *v2Resend, now time.Time) requestVerdict {
	id := base64.RawURLEncoding.EncodeToString(resend.Session)
	if id == sess.ID || sess.Sub == "" {
		return requestResendInvalid
	}
	m.ended.drop(now, m.maxSessions)
	old, rec := m.sessions[id], m.ended.byID[id]
	var window *counterWindow
	switch {
	case old == nil && rec == nil:
		return requestAccepted // a restart, or a record dropped under pressure
	case old != nil && old.owner() == sess.owner():
		if old.window == nil {
			old.window = &counterWindow{}
		}
		window = old.window
	case old == nil && rec.owner == sess.owner():
		window = rec.window
	default:
		return requestResendInvalid
	}
	switch window.take(resend.Ctr, now) {
	case counterNew:
		return requestAccepted
	case counterSeen:
		return requestAlreadyAccepted
	default:
		return requestResendUnknown
	}
}
