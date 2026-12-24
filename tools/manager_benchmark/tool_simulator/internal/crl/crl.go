// Package crl fetches the certificate revocation lists of the manager's TLS
// leaves: GET /crl, the unauthenticated, body-less route an agent uses to learn
// which certificates the manager has revoked (docu/17-crl.md).
//
// The harness itself never needs the answer -- its TLS client skips
// verification (wire.NewAgentClient uses InsecureSkipVerify), so the PEM is
// validated for shape and dropped like every other body (docu/03). What the
// step measures is the route's contract and cost under a fleet: a 404 (nothing
// revoked yet, so no list to serve) is an outcome a real fleet can meet; any
// other refusal is not.
package crl

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/wazuh/wazuh/tools/manager_benchmark/tool_simulator/internal/wire"
)

const path = "/crl"

// pemContentType is the media type a 200 must carry; pemMarker the block every
// served file must contain (the manager answers 404 otherwise, so a 200 without
// it is a contract violation on the manager's side).
const (
	pemContentType = "application/x-pem-file"
	pemMarker      = "-----BEGIN X509 CRL-----"
)

// Result is what the caller records: the status, latency and body size. The
// body is otherwise validated and dropped.
type Result struct {
	Status   int
	Latency  time.Duration
	BodySize int
}

// ErrProtocol signals a run-invalidating answer: a 200 whose body is not a CRL
// PEM (or is not labelled as one), or a status the contract does not name.
// Either means the sender is not talking to the route it thinks it is (a proxy,
// a prefix mismatch answered by something else), not load (docu/10).
type ErrProtocol struct{ msg string }

func (e *ErrProtocol) Error() string { return e.msg }

// Request sends one GET /crl.
//
// 200 (CRL served), 404 (the manager has no list to serve) and 429 (the route's
// rate limit, `remote.https.cacerts_rate_limit`) are all ORDINARY results the
// caller records: they are contract outcomes a real fleet can meet, not
// failures of the measurement. Unlike /cacerts the route has no 503, so a 503
// is a protocol error. Do() adds the bearer in agent mode; the route ignores
// it, so it is harmless.
//
// The 429 must NOT be an ErrProtocol. The limit is per endpoint and
// fleet-wide, so a harness asking faster than it -- which is what a capacity
// run does -- earns 429s from a perfectly healthy manager; treating them as
// protocol errors would abort the run instead of measuring it.
func Request(c *wire.Client, now int64) (Result, error) {
	resp, err := c.Do("GET", path, nil, "", "", now, false)
	if err != nil {
		return Result{}, err
	}
	result := Result{Status: resp.Status, Latency: resp.Latency, BodySize: len(resp.Body)}

	switch resp.Status {
	case 200:
		// A "success" that would not tell an agent about any revocation is worse than a
		// refusal: name it rather than count it as a served list.
		if mediaType := strings.ToLower(strings.TrimSpace(strings.Split(resp.ContentType, ";")[0])); mediaType != pemContentType {
			return result, &ErrProtocol{fmt.Sprintf("crl: 200 with Content-Type %q, want %q", resp.ContentType, pemContentType)}
		}
		if !bytes.Contains(resp.Body, []byte(pemMarker)) {
			return result, &ErrProtocol{fmt.Sprintf("crl: 200 without a CRL block: %s", truncate(resp.Body))}
		}
	case 404, 429:
		// Contract outcomes, recorded as such.
	default:
		return result, &ErrProtocol{fmt.Sprintf("crl answered %d: %s", resp.Status, truncate(resp.Body))}
	}
	return result, nil
}

func truncate(b []byte) string {
	const max = 200
	if len(b) > max {
		return string(b[:max]) + "…"
	}
	return string(b)
}
