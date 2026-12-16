// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/pipiobjo/opnsense-api-spec/internal/jsonfile"
	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// cmdLost lists what the first report confirmed and the second does not
// (verify.Lost), one per line; an error when there is something.
func cmdLost(w io.Writer, withdrawn, before, after string) error {
	var a, b verify.Report
	if err := jsonfile.Read(before, &a); err != nil {
		return err
	}
	if err := jsonfile.Read(after, &b); err != nil {
		return err
	}
	list, err := verify.LoadWithdrawn(withdrawn)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lost, ok := verify.Lost(&a, &b, list)
	if !ok {
		fmt.Fprintf(w, "not compared: the earlier result is of other software or more packages (%s, %s)\n", a.Composition, b.Composition)
		return nil
	}
	for _, l := range lost {
		fmt.Fprintln(w, l)
	}
	if len(lost) > 0 {
		return fmt.Errorf("%d endpoints lost what generator %s confirmed on the same software; fix it, or name it in %s with the reason", len(lost), a.Generator, withdrawn)
	}
	fmt.Fprintf(w, "nothing lost against generator %s\n", a.Generator)
	return nil
}
