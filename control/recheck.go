// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

// Recheck independently repeats a saved decision on the supplied inputs.
// Report paths inside JSON are data, never file names to open. A successful
// comparison returns only the reproduced status, never an approval.
func Recheck(ctx context.Context, root, mode string, paths []string, report string, budget int) (string, error) {
	if err := validBudget(budget); err != nil {
		return "", err
	}
	data, err := readRegular(ctx, report, 4<<20)
	if err != nil {
		return "", err
	}
	want, err := reportObject(data)
	if err != nil {
		return "", err
	}
	var fresh []byte
	switch mode {
	case "verify":
		if len(paths) != 3 {
			return "", errors.New("expected current, candidate and operator")
		}
		a, e := VerifyWithBudget(ctx, root, Files{paths[0], paths[1], paths[2]}, budget)
		if e == nil {
			fresh, err = a.Receipt()
		} else {
			var r *Rejection
			if !errors.As(e, &r) || r.Code != 1 {
				return "", e
			}
			fresh = r.Report
		}
	case "profile", "execution", "tracking", "translation", "routing":
		result, e := Inspect(ctx, root, mode, paths, budget)
		if e != nil {
			return "", e
		}
		fresh, err = json.Marshal(result)
	default:
		return "", errors.New("unsupported recheck mode")
	}
	if err != nil {
		return "", err
	}
	got, err := reportObject(fresh)
	if err != nil || !sameJSON(want, got) {
		return "", errors.New("report differs from fresh verification")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return got["status"].(string), nil
}

func reportObject(data []byte) (object, error) {
	if err := sizedDocument(data, 32, 4<<20); err != nil {
		return nil, err
	}
	var m object
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	switch m["status"] {
	case "PASS", "FAIL", "MATCH":
		return m, nil
	}
	return nil, errors.New("expected a conclusive report")
}
