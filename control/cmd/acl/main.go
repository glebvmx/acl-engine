// SPDX-License-Identifier: Apache-2.0

// Command acl checks policy files. It never applies a firewall change.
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
	"syscall"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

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
	usage := errors.New("usage: acl diff|verify|equivalent|profile|replay|tracking|routing|translation|execution [-root DIR] [-budget N] FILES...")
	if len(args) == 0 {
		return unknown(usage)
	}
	fs := flag.NewFlagSet("acl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", ".", "repository root")
	budget := fs.Int("budget", acl.DefaultBudget, "work units")
	if fs.Parse(args[1:]) != nil {
		return unknown(usage)
	}
	switch args[0] {
	case "profile", "replay", "tracking", "routing", "translation", "execution":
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
		raw, err := approval.Receipt()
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
