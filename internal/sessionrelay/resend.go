// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"container/list"
	"encoding/base64"
	"time"
)

// After a clear 401 the SDK makes a new session and sends its request again.
// Whoever carries the traffic can invent that 401, keep the first copy, and
// deliver both. So the second copy names the first, and the relay runs one.

const (
	// endedSessionKeep is how long an expired session's record is kept: without
	// it, a resend held until the first session expired would find nothing.
	endedSessionKeep = 30 * time.Minute
	// maxEndedPerOwner caps one person's records for one app, so that one person
	// cannot push out everyone's.
	maxEndedPerOwner = 256
)

// sessionOwner is who a session is for: the app host and the subject, and the
// client and page origin a statement named (both empty without one). A resend
// is claimed only by a session of the same owner, so a session opened from
// another site never answers for, or cancels, a request one page sent.
type sessionOwner struct{ host, sub, client, origin string }

func (s *Session) owner() sessionOwner {
	return sessionOwner{s.Host, s.Sub, s.ClientID, s.Origin}
}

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
	byID    map[string]*list.Element // of *endedSession, in all
	byOwner map[sessionOwner][]*list.Element
	all     list.List
}

func (e *endedSessions) get(id string) *endedSession {
	if el := e.byID[id]; el != nil {
		return el.Value.(*endedSession)
	}
	return nil
}

func (e *endedSessions) add(id string, s *Session, now time.Time, limit int) {
	if e.byID == nil {
		e.byID = make(map[string]*list.Element)
		e.byOwner = make(map[sessionOwner][]*list.Element)
	}
	e.drop(now, limit-1)
	owner := s.owner()
	if own := e.byOwner[owner]; len(own) >= maxEndedPerOwner {
		e.remove(own[0])
	}
	el := e.all.PushBack(&endedSession{id: id, owner: owner, window: s.window, until: now.Add(endedSessionKeep)})
	e.byID[id] = el
	e.byOwner[owner] = append(e.byOwner[owner], el)
}

// drop removes the records whose time is over, and the oldest above limit.
func (e *endedSessions) drop(now time.Time, limit int) {
	for el := e.all.Front(); el != nil; el = e.all.Front() {
		if e.all.Len() <= limit && !now.After(el.Value.(*endedSession).until) {
			return
		}
		e.remove(el)
	}
}

// remove drops a record that is its owner's oldest.
func (e *endedSessions) remove(el *list.Element) {
	rec := e.all.Remove(el).(*endedSession)
	delete(e.byID, rec.id)
	own := e.byOwner[rec.owner]
	own[0] = nil
	if own = own[1:]; len(own) == 0 {
		delete(e.byOwner, rec.owner)
	} else {
		e.byOwner[rec.owner] = own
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
	old, rec := m.sessions[id], m.ended.get(id)
	if old != nil && old.Sub == "" {
		// It leaves no record, so once it expired it counts as unknown, swept or
		// not. Before that, its copy may have run or may still run.
		if !now.After(old.ExpiresAt) {
			return requestResendUnknown
		}
		old = nil
	}
	var window *counterWindow
	switch {
	case old == nil && rec == nil:
		// A restart, a record dropped under pressure, or a session that ended
		// long ago. A resend comes soon after its session was made; one held for
		// longer than a record lives may have outlived the first copy's.
		if now.Sub(sess.created) > endedSessionKeep {
			return requestResendUnknown
		}
		return requestAccepted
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
