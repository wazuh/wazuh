package runner

import (
	"context"

	"github.com/wazuh/wazuh/tools/manager_benchmark/tool_simulator/internal/crl"
)

// runCrl sends one GET /crl: the revocation-list request a real agent makes to
// learn which of the manager's TLS leaves are revoked (docu/17-crl.md).
// Body-less and unauthenticated, like /cacerts, so a lane of it shows the fixed
// per-request cost of the TLS listener with the list served behind it.
//
// The harness does not USE the CRL (its TLS client skips verification); it
// checks the answer's shape and records the status.
func (a *agent) runCrl(ctx context.Context, lane string) {
	if err := a.r.sessionLimiter.Wait(ctx); err != nil {
		return
	}

	a.r.requestStarted()
	res, err := crl.Request(a.client, now())
	a.r.requestFinished()

	if err != nil {
		// A protocol error still produced a real answer, so record it and then
		// invalidate the run: a 200 without a CRL, or a status the contract does
		// not name, means the sender is not talking to remoted's /crl (docu/10).
		if perr, ok := err.(*crl.ErrProtocol); ok {
			a.r.reg.RecordCrl(a.fleet.Name, lane, res.Status, us(res.Latency))
			a.r.fatalf("agent %s crl: %v", a.id, perr)
			return
		}
		a.r.reg.RecordTransportError(a.fleet.Name, lane)
		return
	}

	// 404 (no list to serve) and 429 (the route's rate limit) are the manager's
	// contract outcomes, recorded as such; a scenario's `expected` block decides
	// whether they are acceptable for the run.
	a.r.reg.RecordCrl(a.fleet.Name, lane, res.Status, us(res.Latency))
}
