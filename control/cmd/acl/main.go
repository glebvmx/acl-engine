// SPDX-License-Identifier: Apache-2.0

// Command acl runs Rattle ACL Engine. It never applies a firewall change.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

const help = `Rattle ACL Engine
Usage: acl COMMAND [options] FILES...

  recheck      MODEL INPUTS... REPORT        Repeat a check and compare the full report
  recheck      -generation N [-namespace ID] backend CURRENT CANDIDATE OPERATOR RUNNING REPORT
                                             Reproduce the original exact or counter report
  profile-measure CURRENT CANDIDATE OPERATOR Count both families per interface pair
  measure      CURRENT CANDIDATE OPERATOR    Check exact IPv4 volumes with AnTT
  diff         CURRENT CANDIDATE OPERATOR    Diagnostic changes and witnesses
  verify       CURRENT CANDIDATE OPERATOR    Check a policy change with AnTT (v2)
  equivalent   CURRENT CANDIDATE             Compare allowed traffic
  shadow       ACL INDEX                     Check whether a rule can win
  shadows      ACL                           Check every rule and the complete list
  remove       ACL INDEX...                  Check a proposed batch deletion
  backend      -generation N CURRENT CANDIDATE OPERATOR RUNNING
                                             Check an IPv4 input snapshot

Other models: profile, replay, execution, tracking, translation, routing, forwarding.
For recheck use the original operands, including any indices, then the report.
Use positive decimal IDs without leading zeros. Omit -namespace for exact reports.
Use -root DIR and -budget N after the command and before input paths.
Use acl version for component versions. See docs/go.md for formats and exits.
A diagnostic diff never authorizes a change. No command installs rules.
`

func run(ctx context.Context, args []string, out io.Writer) int {
	emit := func(v any, code int) int {
		if err := json.NewEncoder(out).Encode(v); err != nil {
			return 2
		}
		return code
	}
	unknown := func(err error) int {
		var r *acl.Rejection
		if errors.As(err, &r) {
			return emit(json.RawMessage(r.Report), r.Code)
		}
		return emit(map[string]string{"status": "UNKNOWN", "reason": err.Error()}, 2)
	}
	usage := errors.New("usage: acl help or acl recheck|measure|diff|verify|equivalent|remove|shadow|shadows|backend|profile-measure|profile|replay|execution|tracking|translation|routing|forwarding [-root DIR] [-budget N] FILES...")
	if len(args) == 1 {
		switch args[0] {
		case "version", "--version":
			return emit(map[string]string{"kind": "version", "name": "Rattle ACL Engine", "version": acl.Version, "core": "rattle_net_acl", "core_version": acl.CoreVersion}, 0)
		case "help", "--help", "-h":
			if _, err := io.WriteString(out, help); err != nil {
				return 2
			}
			return 0
		}
	}
	if len(args) == 0 {
		return unknown(usage)
	}
	fs := flag.NewFlagSet("acl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "repository root")
	budget := fs.Int("budget", acl.DefaultBudget, "work units")
	var generation, namespace uint64
	if args[0] == "backend" {
		fs.Uint64Var(&generation, "generation", 0, "running configuration generation")
	} else if args[0] == "recheck" {
		// Preserve the backend flag's base-0 generation syntax on recheck.
		positive := func(dst *uint64, base int) func(string) error {
			return func(value string) error {
				n, err := strconv.ParseUint(value, base, 64)
				if err != nil || n == 0 || *dst != 0 {
					return usage
				}
				*dst = n
				return nil
			}
		}
		fs.Func("generation", "original configuration generation", positive(&generation, 0))
		fs.Func("namespace", "original namespace for a counter report", positive(&namespace, 10))
	}
	if fs.Parse(args[1:]) != nil {
		return unknown(usage)
	}
	switch args[0] {
	case "recheck":
		if fs.NArg() < 3 {
			return unknown(usage)
		}
		n := fs.NArg() - 1
		var status string
		var err error
		if fs.Arg(0) == "backend" {
			if n != 5 || generation == 0 {
				return unknown(usage)
			}
			live := acl.LiveFiles{Files: acl.Files{Current: fs.Arg(1), Candidate: fs.Arg(2), Operator: fs.Arg(3)}, Running: fs.Arg(4), Generation: generation}
			status, err = acl.RecheckLive(ctx, *root, live, namespace, fs.Arg(n), *budget)
		} else {
			if generation != 0 || namespace != 0 {
				return unknown(usage)
			}
			status, err = acl.Recheck(ctx, *root, fs.Arg(0), fs.Args()[1:n], fs.Arg(n), *budget)
		}
		if err != nil {
			return unknown(err)
		}
		code := 0
		if status == "FAIL" || status == "DIFFERENT" {
			code = 1
		}
		return emit(map[string]string{"kind": "recheck", "model": fs.Arg(0), "status": status}, code)
	case "remove":
		if fs.NArg() < 2 || fs.NArg()-1 > acl.MaxRules {
			return unknown(usage)
		}
		var positions []int
		for _, raw := range fs.Args()[1:] {
			pos, err := strconv.Atoi(raw)
			if err != nil {
				return unknown(usage)
			}
			positions = append(positions, pos)
		}
		r, err := acl.CheckRemoval(ctx, *root, fs.Arg(0), positions, *budget)
		if err != nil {
			return unknown(err)
		}
		if r.Status == "DIFFERENT" {
			return emit(r, 1)
		}
		if _, err := r.Recommend(ctx, fs.Arg(0), positions); err != nil {
			return unknown(err)
		}
		return emit(r, 0)
	case "shadow":
		if fs.NArg() != 2 {
			return unknown(usage)
		}
		idx, e := strconv.Atoi(fs.Arg(1))
		if e != nil {
			return unknown(e)
		}
		r, e := acl.CheckShadow(ctx, *root, fs.Arg(0), idx, *budget)
		if e != nil {
			return unknown(e)
		}
		return emit(r, 0)
	case "shadows":
		if fs.NArg() != 1 {
			return unknown(usage)
		}
		r, e := acl.CheckShadows(ctx, *root, fs.Arg(0), *budget)
		if e != nil {
			return unknown(e)
		}
		return emit(r, 0)
	case "backend":
		if fs.NArg() != 4 {
			return unknown(usage)
		}
		a, e := acl.VerifyLive(ctx, *root, acl.LiveFiles{Files: acl.Files{Current: fs.Arg(0), Candidate: fs.Arg(1), Operator: fs.Arg(2)}, Running: fs.Arg(3), Generation: generation}, *budget)
		if e != nil {
			return unknown(e)
		}
		return emit(json.RawMessage(a.Report()), 0)
	case "profile-measure", "profile", "replay", "tracking", "routing", "translation", "execution", "forwarding":
		r, err := acl.Inspect(ctx, *root, args[0], fs.Args(), *budget)
		if err != nil {
			return unknown(err)
		}
		if r["status"] == "FAIL" {
			return emit(r, 1)
		}
		return emit(r, 0)
	}
	if args[0] == "equivalent" && fs.NArg() == 2 {
		r, err := acl.CheckEquivalent(ctx, *root, fs.Arg(0), fs.Arg(1), *budget)
		if err != nil {
			return unknown(err)
		}
		if r.Status == "DIFFERENT" {
			return emit(r, 1)
		}
		return emit(r, 0)
	}
	if fs.NArg() != 3 {
		return unknown(usage)
	}
	files := acl.Files{Current: fs.Arg(0), Candidate: fs.Arg(1), Operator: fs.Arg(2)}
	switch args[0] {
	case "measure":
		engine, err := acl.NewEngine(ctx, files, *budget)
		if err != nil {
			return unknown(err)
		}
		result, err := engine.Measure(ctx, *root)
		if err != nil {
			return unknown(err)
		}
		return emit(result, 0)
	case "diff":
		d, err := acl.Compare(ctx, files, *budget)
		if err != nil {
			return unknown(err)
		}
		code := 0
		if len(d.Violations) != 0 {
			code = 1
		}
		return emit(struct {
			Kind string `json:"kind"`
			acl.Diff
		}{"diagnostic", d}, code)
	case "verify":
		approval, err := acl.VerifyWithBudget(ctx, *root, files, *budget)
		if err != nil {
			return unknown(err)
		}
		raw, err := approval.ReceiptV2()
		if err != nil {
			return unknown(err)
		}
		return emit(json.RawMessage(raw), 0)
	default:
		return unknown(usage)
	}
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout)
	cancel()
	if code == 2 {
		fmt.Fprintln(os.Stderr, "Verification incomplete")
	}
	os.Exit(code)
}
