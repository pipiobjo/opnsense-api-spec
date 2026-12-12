// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pipeline

import (
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/jsonfile"
)

// TestFrozenSeriesInIndex: with three series built, the oldest is frozen
// (ADR 0026): it stays in the index with its files, but neither the
// scheduled plan nor a full local run tests it again, and a refuted form
// from its last test does not keep an alert open that no test can close.
func TestFrozenSeriesInIndex(t *testing.T) {
	dist := t.TempDir()
	for _, r := range [][2]string{{"25.7.11", "25.7"}, {"26.1.11", "26.1"}, {"26.7.9", "26.7"}, {"26.7.10", "26.7"}} {
		c := &fragment.Composition{Release: r[0], CoreVersion: r[0], Series: r[1], Generator: "0.0.1",
			CatalogSHA256: strings.Repeat("a", 64), Fragments: []fragment.Ref{}}
		if err := os.MkdirAll(filepath.Join(dist, r[0]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := jsonfile.Write(filepath.Join(dist, r[0], "composition.json"), c); err != nil {
			t.Fatal(err)
		}
	}
	if err := BuildIndex(dist); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadIndex(filepath.Join(dist, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	frozen := map[string]bool{}
	for _, r := range idx.Releases {
		frozen[r.Release] = r.Frozen
	}
	if !frozen["25.7.11"] || frozen["26.1.11"] || frozen["26.7.9"] || frozen["26.7.10"] {
		t.Fatalf("frozen: %v, want only 25.7.11", frozen)
	}
	if got, want := strings.Join(idx.VerifyPlan(), ","), "26.1.11,26.7.10"; got != want {
		t.Errorf("plan %q, want %q (never verified, frozen left out)", got, want)
	}
	if got, want := strings.Join(idx.Newest(), ","), "26.1.11,26.7.10"; got != want {
		t.Errorf("newest %q, want %q", got, want)
	}
	for i := range idx.Releases {
		if idx.Releases[i].Release == "25.7.11" || idx.Releases[i].Release == "26.7.10" {
			idx.Releases[i].Verified = &IndexVerification{UnreviewedForms: map[string]string{"f": refutedPrefix + "p"}}
		}
	}
	idx.setRefutedForms()
	if got := strings.Join(idx.RefutedForms, "|"); got != "f (26.7.10): p" {
		t.Errorf("refuted forms %q, want only the tested series'", got)
	}
}

// TestMatrixSkipsFrozenSeries: "all" builds only the two newest series
// (ADR 0026); the signing key chain still runs through the frozen one,
// whose newest core introduces the next series' key; naming the frozen
// series still builds it (a manual rebuild).
func TestMatrixSkipsFrozenSeries(t *testing.T) {
	m, p, _ := setup(t)
	key2, key3 := newKey(t), newKey(t)
	m.publishSigned(t, "26.1", "26.1", m.key, []pkgSpec{{"opnsense", "26.1", coreFiles(t, false), keyList(map[string]*rsa.PrivateKey{
		"pkg.test.old": m.key, "pkg.test.next": key2})}})
	m.publishSigned(t, "26.7", "26.7", key2, []pkgSpec{{"opnsense", "26.7", coreFiles(t, false), keyList(map[string]*rsa.PrivateKey{
		"pkg.test.next": key2, "pkg.test.third": key3})}})
	m.publishSigned(t, "27.1", "27.1", key3, []pkgSpec{{"opnsense", "27.1", coreFiles(t, false), nil}})
	p.SeriesFloor = "26.1"

	outs, err := p.Matrix([]string{"all"}, false, false)
	if err != nil {
		t.Fatalf("26.7 and 27.1 must be accepted through the chain from 26.1: %v", err)
	}
	var built []string
	for _, o := range outs {
		built = append(built, o.Release)
	}
	if got := strings.Join(built, ","); got != "26.7,27.1" {
		t.Errorf("all built %q, want 26.7,27.1 (26.1 frozen)", got)
	}
	outs, err = p.Matrix([]string{"26.1"}, false, false)
	if err != nil || len(outs) != 1 || outs[0].Release != "26.1" {
		t.Errorf("a frozen series named explicitly must be built: %v %+v", err, outs)
	}
}
