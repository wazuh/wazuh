// Package metrics records every outcome a run produces and formats the
// artifacts. It is the only package that knows a run is sliced by lane and
// fleet: every count and histogram is recorded at three granularities (global,
// per fleet, per lane) so the summary is one code path (docu/09, docu/11).
//
// The rule is keep everything, judge nothing: there is no verdict here.
package metrics

import "sync/atomic"

// Counters holds every count column of bench.csv, in field order matching the
// documented header. All updated with atomics.
type Counters struct {
	SessionsSent, SessionsOK, SessionsNoop                              uint64
	S409, S400, S401, S403, S413, S500, S503, S503RetryAfter, SessOther uint64

	StatelessSent, St202, StBad400, StBad413, St503, StOther, EventsSent uint64

	// StatelessRetries counts /stateless re-sends of the same batch by an
	// "agent"-batching engine step; StatelessRetriesExhausted the flushes whose
	// try budget ran out (the batch stays buffered for the next flush, as the
	// agent keeps it); EventsDropped the events refused because the step's buffer
	// was at its cap (the agent's drop-newest). Summary JSON only, not bench.csv.
	StatelessRetries, StatelessRetriesExhausted, EventsDropped uint64

	// Scan* are the POST /scan/vd (feed-update re-scan) counters. Scan200 is
	// "queued", not "scanned" -- the manager answers once VD has recorded a
	// durable vd_scan task and the scan runs afterward (docu/14-scan-vd.md). ScanOther
	// collects the 400/401 that also invalidate the run.
	ScanSent, Scan200, Scan409, Scan503, ScanOther uint64

	// Cacerts* are the GET /cacerts (CA distribution) counters. Cacerts200 is
	// a PEM handed out; Cacerts404 the CA file missing on the manager;
	// Cacerts503 the manager refusing a CA the served certificate does
	// not chain to; Cacerts429 the route's own rate limit refusing it before the
	// CA was read (docu/15-cacerts.md). CacertsOther collects what invalidates
	// the run (a 200 without a PEM body, an unexpected status) -- 429 has a
	// counter of its own precisely so it is not conflated with that.
	CacertsSent, Cacerts200, Cacerts404, Cacerts503, Cacerts429, CacertsOther uint64

	// Crl* are the GET /crl (revocation list distribution) counters. Crl200 is
	// a CRL PEM handed out; Crl404 the manager having no list to serve; Crl429
	// the route's own rate limit refusing it before the list was read
	// (docu/17-crl.md). CrlOther collects what invalidates the run (a 200
	// without a CRL block, an unexpected status -- 503 included, the route has
	// none) -- 429 has a counter of its own precisely so it is not conflated
	// with that.
	CrlSent, Crl200, Crl404, Crl429, CrlOther uint64

	// EnrollHTTPS* are the POST /enroll (enrollment-token self-enrollment)
	// counters (docu/16-enroll-https.md). EnrollHTTPS200 is an agent created;
	// EnrollHTTPS401 the manager refusing the bearer (unknown, expired or revoked
	// token, or a clock/key problem); EnrollHTTPS403 authd refusing the use of a
	// bearer remoted had verified (no uses left, or revoked/expired between the
	// two checks); EnrollHTTPS409 a duplicate name; EnrollHTTPS429 the route's rate
	// limit refusing it before authd was contacted at all. EnrollHTTPSOther collects
	// what invalidates the run (a 200 without the agent record, an unexpected
	// status) -- 429 has a counter of its own so it is not conflated with that.
	EnrollHTTPSSent, EnrollHTTPS200, EnrollHTTPS401, EnrollHTTPS403, EnrollHTTPS409, EnrollHTTPS429, EnrollHTTPSOther uint64

	// RetriesFeed counts feed-not-ready (503+Retry-After) re-sends; Retries503
	// counts bare-503 (backpressure) re-sends; RetriesExhausted counts sessions
	// whose retry budget ran out while the server was still answering 503.
	RetriesFeed, Retries503, RetriesExhausted, TransportErrors uint64
	BytesSent, DocumentsSent                                   uint64

	StartupOK, StartupErr, NotifyOK, NotifyErr, ShutdownOK, ShutdownErr uint64
	DeletesOK, DeletesErr                                               uint64

	AbandonedOnDrain uint64
}

// bucket is the counters plus latency histograms for one granularity.
type bucket struct {
	c     Counters
	hists map[string]*Histogram // one per request kind, keyed as newBucket lists them
}

func newBucket() *bucket {
	return &bucket{hists: map[string]*Histogram{
		"session":      NewHistogram(),
		"stateless":    NewHistogram(),
		"notify":       NewHistogram(),
		"startup":      NewHistogram(),
		"shutdown":     NewHistogram(),
		"scan":         NewHistogram(),
		"cacerts":      NewHistogram(),
		"crl":          NewHistogram(),
		"enroll_https": NewHistogram(),
	}}
}

// Registry is the run's whole record.
type Registry struct {
	global *bucket
	fleets map[string]*bucket
	lanes  map[string]*bucket
}

// NewRegistry pre-creates a bucket per fleet and per lane, so the hot path never
// allocates or locks a map.
func NewRegistry(fleetNames, laneNames []string) *Registry {
	r := &Registry{
		global: newBucket(),
		fleets: make(map[string]*bucket, len(fleetNames)),
		lanes:  make(map[string]*bucket, len(laneNames)),
	}
	for _, f := range fleetNames {
		r.fleets[f] = newBucket()
	}
	for _, l := range laneNames {
		r.lanes[l] = newBucket()
	}
	return r
}

// forEach applies fn to the global bucket and the (fleet, lane) buckets that
// exist. A missing fleet/lane (e.g. a synthetic uds id) is simply skipped.
func (r *Registry) forEach(fleet, lane string, fn func(*bucket)) {
	fn(r.global)
	if b, ok := r.fleets[fleet]; ok {
		fn(b)
	}
	if b, ok := r.lanes[lane]; ok {
		fn(b)
	}
}

func (r *Registry) add(fleet, lane string, pick func(*Counters) *uint64, n uint64) {
	r.forEach(fleet, lane, func(b *bucket) { atomic.AddUint64(pick(&b.c), n) })
}

// RecordSession classifies a /stateful outcome by status and the noop flag,
// records its latency, and adds the payload sizes.
func (r *Registry) RecordSession(fleet, lane string, status int, noop bool, retryAfter bool, latencyUS, bytes, docs uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.SessionsSent }, 1)
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.BytesSent }, bytes)
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.DocumentsSent }, docs)
	r.observe(fleet, lane, "session", latencyUS)

	switch status {
	case 200:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.SessionsOK }, 1)
		if noop {
			r.add(fleet, lane, func(c *Counters) *uint64 { return &c.SessionsNoop }, 1)
		}
	case 400:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S400 }, 1)
	case 401:
		// Its own bucket, never folded into "other": an unauthenticated request
		// measured nothing, and a run full of them must not read as mere noise.
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S401 }, 1)
	case 403:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S403 }, 1)
	case 409:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S409 }, 1)
	case 413:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S413 }, 1)
	case 500:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S500 }, 1)
	case 503:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S503 }, 1)
		if retryAfter {
			r.add(fleet, lane, func(c *Counters) *uint64 { return &c.S503RetryAfter }, 1)
		}
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.SessOther }, 1)
	}
}

// RecordFeedRetry counts one feed-not-ready re-send.
func (r *Registry) RecordFeedRetry(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.RetriesFeed }, 1)
}

// RecordRetry503 counts one bare-503 (backpressure) re-send.
func (r *Registry) RecordRetry503(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Retries503 }, 1)
}

// RecordRetryExhausted counts a session abandoned with its retry budget spent
// (max_attempts reached, or the feed budget expired) while still answering 503.
func (r *Registry) RecordRetryExhausted(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.RetriesExhausted }, 1)
}

// RecordStatelessRetry counts one re-send of a /stateless batch.
func (r *Registry) RecordStatelessRetry(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StatelessRetries }, 1)
}

// RecordStatelessRetryExhausted counts a flush whose try budget ran out.
func (r *Registry) RecordStatelessRetryExhausted(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StatelessRetriesExhausted }, 1)
}

// RecordEventsDropped counts events refused by a full agent-batching buffer.
func (r *Registry) RecordEventsDropped(fleet, lane string, events uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EventsDropped }, events)
}

// RecordStateless classifies a /stateless outcome and records its latency.
func (r *Registry) RecordStateless(fleet, lane string, status int, events uint64, latencyUS uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StatelessSent }, 1)
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EventsSent }, events)
	r.observe(fleet, lane, "stateless", latencyUS)
	switch status {
	case 202:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.St202 }, 1)
	case 400:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StBad400 }, 1)
	case 413:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StBad413 }, 1)
	case 503:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.St503 }, 1)
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.StOther }, 1)
	}
}

// RecordScanVD classifies a POST /scan/vd outcome and records its latency.
//
// The latency is the ADMISSION time (offset check plus one local UDS round
// trip), never a scan duration: 200 means VD recorded the request as a
// durable vd_scan task (or coalesced it into one already pending), and the
// scan runs afterward, when task-manager dispatches that task to
// inventory-sync's VD scan lane. 409 (version_mismatch) and 503 (VD did not queue it; the body
// names the cause) are contract outcomes of real fleet traffic; anything else
// lands in ScanOther, which for a 400/401 comes with the run being invalidated
// by the caller.
func (r *Registry) RecordScanVD(fleet, lane string, status int, latencyUS uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.ScanSent }, 1)
	r.observe(fleet, lane, "scan", latencyUS)
	switch status {
	case 200:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Scan200 }, 1)
	case 409:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Scan409 }, 1)
	case 503:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Scan503 }, 1)
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.ScanOther }, 1)
	}
}

// RecordCacerts classifies a GET /cacerts outcome and records its latency.
//
// 200 (the CA PEM served), 404 (no CA file on the manager), 503 (the manager
// refuses to hand out a CA the served certificate does not chain to) and 429 (the
// route's rate limit) are the contract outcomes; anything else lands in
// CacertsOther, which the caller pairs with invalidating the run (a status the
// contract does not name, or a 200 that did not carry a PEM).
func (r *Registry) RecordCacerts(fleet, lane string, status int, latencyUS uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.CacertsSent }, 1)
	// A 429 is refused before the handler runs, so its latency is the limiter's and not the
	// route's: it stays out of the percentiles for the same reason remoted keeps it out of its
	// own histogram (endpoints/rateLimitGate.hpp) -- during the very burst the limit exists for,
	// those near-zero samples would dominate p50/p99 and hide what the served requests cost.
	if status != 429 {
		r.observe(fleet, lane, "cacerts", latencyUS)
	}
	switch status {
	case 200:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Cacerts200 }, 1)
	case 404:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Cacerts404 }, 1)
	case 503:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Cacerts503 }, 1)
	case 429:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Cacerts429 }, 1)
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.CacertsOther }, 1)
	}
}

// RecordCrl classifies a GET /crl outcome and records its latency.
//
// 200 (a CRL served), 404 (no list to serve) and 429 (the route's rate limit)
// are the contract outcomes; anything else lands in CrlOther, which the caller
// pairs with invalidating the run (a status the contract does not name -- 503
// included -- or a 200 that did not carry a CRL).
func (r *Registry) RecordCrl(fleet, lane string, status int, latencyUS uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.CrlSent }, 1)
	// A 429 is refused before the handler runs, so its latency is the limiter's and not the
	// route's: it stays out of the percentiles, as for RecordCacerts.
	if status != 429 {
		r.observe(fleet, lane, "crl", latencyUS)
	}
	switch status {
	case 200:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Crl200 }, 1)
	case 404:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Crl404 }, 1)
	case 429:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.Crl429 }, 1)
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.CrlOther }, 1)
	}
}

// RecordEnrollHTTPS classifies a POST /enroll (enrollment token) outcome and
// records its latency.
//
// 200 (agent created), 401 (bearer refused), 403 (authd refused the use of a
// verified token), 409 (duplicate name) and 429 (the route's rate limit, refused
// before authd was contacted) are the contract outcomes; anything else lands in
// EnrollHTTPSOther, which the caller pairs with invalidating the run
// (docu/16-enroll-https.md).
func (r *Registry) RecordEnrollHTTPS(fleet, lane string, status int, latencyUS uint64) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPSSent }, 1)
	// A 429 is refused before the handler runs, so its latency is the limiter's and not the
	// route's: it stays out of the percentiles for the same reason remoted keeps it out of its
	// own histogram (endpoints/rateLimitGate.hpp) -- during the very burst the limit exists for,
	// those near-zero samples would dominate p50/p99 and hide what the served requests cost.
	if status != 429 {
		r.observe(fleet, lane, "enroll_https", latencyUS)
	}
	switch status {
	case 200:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPS200 }, 1)
	case 401:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPS401 }, 1)
	case 403:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPS403 }, 1)
	case 409:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPS409 }, 1)
	case 429:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPS429 }, 1)
	default:
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.EnrollHTTPSOther }, 1)
	}
}

// RecordControl records a startup/notify/shutdown outcome and latency. Each
// kind has its own histogram in newBucket: observe drops a kind without one.
func (r *Registry) RecordControl(fleet, kind string, ok bool, latencyUS uint64) {
	r.observe(fleet, "", kind, latencyUS)
	pick := map[[2]string]func(*Counters) *uint64{
		{"startup", "ok"}:   func(c *Counters) *uint64 { return &c.StartupOK },
		{"startup", "err"}:  func(c *Counters) *uint64 { return &c.StartupErr },
		{"notify", "ok"}:    func(c *Counters) *uint64 { return &c.NotifyOK },
		{"notify", "err"}:   func(c *Counters) *uint64 { return &c.NotifyErr },
		{"shutdown", "ok"}:  func(c *Counters) *uint64 { return &c.ShutdownOK },
		{"shutdown", "err"}: func(c *Counters) *uint64 { return &c.ShutdownErr },
	}
	res := "ok"
	if !ok {
		res = "err"
	}
	if f := pick[[2]string{kind, res}]; f != nil {
		r.add(fleet, "", f, 1)
	}
}

// RecordDelete records a POST /_internal/agents/delete outcome.
func (r *Registry) RecordDelete(fleet, lane string, ok bool) {
	if ok {
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.DeletesOK }, 1)
	} else {
		r.add(fleet, lane, func(c *Counters) *uint64 { return &c.DeletesErr }, 1)
	}
}

// RecordTransportError counts a response that never arrived.
func (r *Registry) RecordTransportError(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.TransportErrors }, 1)
}

// RecordAbandoned counts a session still in flight at drain timeout.
func (r *Registry) RecordAbandoned(fleet, lane string) {
	r.add(fleet, lane, func(c *Counters) *uint64 { return &c.AbandonedOnDrain }, 1)
}

// RecordAbandonedN counts n requests still in flight when the drain window
// closed. Attribution is global-only: at that point the runner only knows how
// many are left, not whose they were.
func (r *Registry) RecordAbandonedN(n uint64) {
	if n > 0 {
		r.add("", "", func(c *Counters) *uint64 { return &c.AbandonedOnDrain }, n)
	}
}

func (r *Registry) observe(fleet, lane, kind string, us uint64) {
	r.forEach(fleet, lane, func(b *bucket) {
		if h := b.hists[kind]; h != nil {
			h.Observe(us)
		}
	})
}

// TransportErrorTotal reads the global transport-error count (for the exit-code
// decision).
func (r *Registry) TransportErrorTotal() uint64 {
	return atomic.LoadUint64(&r.global.c.TransportErrors)
}
