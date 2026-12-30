// SPDX-License-Identifier: Apache-2.0

// Package control implements the Rattle ACL Engine Go API. It compares
// IPv4 policies, checks proposed changes and never installs firewall rules.
package control

import "context"

// Version identifies the engine source distribution.
const Version = "0.0.14"

// CoreVersion identifies the separately packaged Rattle library.
const CoreVersion = "0.0.2"

// Engine holds one immutable snapshot of a policy change. Its diagnostic
// and proof checks use the same three documents, with a fresh work budget
// per call. A zero Engine cannot compare or authorize anything.
type Engine struct {
	input  snapshot
	budget int
}

// NewEngine reads the current ACL, candidate and operator constraints once.
// The caller must keep the files stable during capture and control the source
// of the constraints. Loading a snapshot does not check or approve a policy.
func NewEngine(ctx context.Context, files Files, budget int) (Engine, error) {
	if err := validBudget(budget); err != nil {
		return Engine{}, err
	}
	s, err := fingerprint(ctx, files)
	if err != nil {
		return Engine{}, err
	}
	return Engine{input: s, budget: budget}, nil
}

// Compare computes a diagnostic diff. No proof toolchain is required.
func (e Engine) Compare(ctx context.Context) (Diff, error) {
	if err := e.ready(ctx); err != nil {
		return Diff{}, err
	}
	all, err := parsePolicies(e.input, false)
	if err != nil {
		return Diff{}, err
	}
	return compare(ctx, all, e.budget)
}

// Verify checks a fresh proof against the captured bytes using the trusted
// checkout at root. It does not rely on a previous Compare result. Use
// Approval.Transaction under the writer lock to detect subsequent changes.
func (e Engine) Verify(ctx context.Context, root string) (Approval, error) {
	if err := e.ready(ctx); err != nil {
		return Approval{}, err
	}
	return verifySnapshot(ctx, root, e.input, e.budget)
}

func (e Engine) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return validBudget(e.budget)
}
