package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"time"
)

// errNothingToReport: this enclave has no credential, or no locator, to report
// with. Trying again does not change that.
var errNothingToReport = errors.New("nothing to report")

const (
	// The first reportFastTries failures are tried again after about
	// reportSoon, later ones and any refusal after about reportLater.
	reportSoon      = 30 * time.Second
	reportLater     = 5 * time.Minute
	reportFastTries = 10
	// reportTimeout bounds one try.
	reportTimeout = time.Minute
)

// reportPause waits between two tries; tests replace it.
var reportPause = func(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// report is one thing a boot tells the control plane.
type report struct {
	name  string
	send  func(ctx context.Context) error
	tries int
	wait  time.Duration
	done  bool
}

// ReportBoot sends this boot's measurements, then the locator of the /data key,
// each repeated until it is received. startClock starts the trusted clock both
// need; it is repeated too. It returns when nothing is left to send, or when
// ctx ends.
func ReportBoot(ctx context.Context, cfg Config, startClock func(context.Context) error) {
	sendReports(ctx, startClock, []*report{
		{name: "measurements", send: func(ctx context.Context) error { return ReportMeasurements(ctx, cfg) }},
		{name: "data key locator", send: func(ctx context.Context) error { return ConfirmBootLocator(ctx, cfg) }},
	})
}

func sendReports(ctx context.Context, startClock func(context.Context) error, reports []*report) {
	for try := 1; ; try++ {
		err := startClock(ctx)
		if err == nil {
			break
		}
		fmt.Fprintf(os.Stderr, "manager-bootstrap: boot not reported yet: %v\n", err)
		reportPause(ctx, reportWait(try, err))
		if ctx.Err() != nil {
			return
		}
	}
	for {
		next := time.Duration(-1)
		for _, r := range reports {
			if !r.done && r.wait <= 0 {
				r.try(ctx)
			}
			if !r.done && (next < 0 || r.wait < next) {
				next = r.wait
			}
		}
		if next < 0 {
			return
		}
		reportPause(ctx, next)
		if ctx.Err() != nil {
			return
		}
		for _, r := range reports {
			r.wait -= next
		}
	}
}

func (r *report) try(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	r.tries++
	err := r.send(ctx)
	switch {
	case err == nil:
		r.done = true
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s received (try %d)\n", r.name, r.tries)
	case errors.Is(err, errNothingToReport):
		r.done = true
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s not sent: %v\n", r.name, err)
	default:
		r.wait = reportWait(r.tries, err)
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s not received, trying again: %v\n", r.name, err)
	}
}

// reportWait is the wait after failure number try: between half and one and a
// half times the pace, so that machines do not all call at once.
func reportWait(try int, err error) time.Duration {
	pace := reportSoon
	if try >= reportFastTries || errors.Is(err, errHTTPUnauthorized) || errors.Is(err, errHTTPForbidden) || errors.Is(err, errLocatorRefused) {
		pace = reportLater
	}
	return pace/2 + rand.N(pace)
}
