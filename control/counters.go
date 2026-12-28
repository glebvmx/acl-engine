// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

// CounterApproval is a single-use v2 grant for a particular namespace and
// generation. The caller authenticates the snapshots and holds the writer lock.
type CounterApproval struct{ approval *grant }

// CounterAudit records the two unmodified listings by digest. An audit alone
// never authorizes a transaction.
type CounterAudit struct {
	VerifiedSHA256  string `json:"verified_running_sha256"`
	RefreshedSHA256 string `json:"refreshed_running_sha256"`
}

// VerifyLiveCounters opts into monotone counter comparison. Namespace must be
// a trusted positive identifier for the lifetime of the protected namespace.
func VerifyLiveCounters(ctx context.Context, root string, live LiveFiles, namespace uint64, budget int) (CounterApproval, error) {
	if namespace == 0 {
		return CounterApproval{}, inconclusive(ctx, errors.New("missing namespace identity"))
	}
	g, err := verifyLive(ctx, root, live, budget, namespace)
	return CounterApproval{g}, err
}

// Report returns a copy of the v2 report, including the initial listing digest.
func (a CounterApproval) Report() []byte {
	return LiveApproval{a.approval}.Report()
}

// Consume spends the grant even on failure. When both listings are available,
// the audit identifies their exact bytes. Only a nil error permits submission.
func (a CounterApproval) Consume(ctx context.Context, live LiveFiles, namespace uint64, report []byte) ([]byte, CounterAudit, error) {
	var audit CounterAudit
	tx, err := a.approval.consume(ctx, live, namespace, report, &audit)
	return tx, audit, err
}

type counterSnapshot struct {
	raw    string
	masked []byte
	totals []uint64
}

// Call only after decodeTable(listing, true) has checked the full grammar,
// exact counter positions, two unsigned fields and unique keys. Token offsets
// preserve whitespace, key escapes, order, handles and all other source bytes.
func maskCounters(listing []byte, rules int) (*counterSnapshot, error) {
	d := json.NewDecoder(bytes.NewReader(listing))
	d.UseNumber()
	s := &counterSnapshot{raw: digest(listing), masked: make([]byte, 0, len(listing))}
	var last string
	var start int
	inCounter := false
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch v := t.(type) {
		case json.Delim:
			inCounter = v == '{' && last == "counter"
		case json.Number:
			if inCounter && (last == "bytes" || last == "packets") {
				n, err := strconv.ParseUint(v.String(), 10, 64)
				if err != nil {
					return nil, err
				}
				end := int(d.InputOffset())
				s.masked = append(s.masked, listing[start:end-len(v)]...)
				s.masked = append(s.masked, 0) // impossible in valid UTF-8 JSON text
				s.totals = append(s.totals, n)
				start = end
			}
		}
		last, _ = t.(string)
	}
	if len(s.totals) != 2*(rules+2) { // fragment guard, ACL rules, fallback
		return nil, errors.New("incomplete counter snapshot")
	}
	s.masked = append(s.masked, listing[start:]...)
	return s, nil
}

func (s *counterSnapshot) accepts(next *counterSnapshot) bool {
	if !bytes.Equal(s.masked, next.masked) || len(s.totals) != len(next.totals) {
		return false
	}
	for i, old := range s.totals {
		if next.totals[i] < old {
			return false
		}
	}
	return true
}
