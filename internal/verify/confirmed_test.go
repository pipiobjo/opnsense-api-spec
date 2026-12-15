// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"slices"
	"testing"
)

// A field counts as confirmed only with a value that was read back: not
// with "", a refused value, one read back otherwise or one not compared.
func TestConfirmedFields(t *testing.T) {
	ps := []Probe{
		{Field: "good", Value: "1", Accept: true, Outcome: OutcomeAgreed},
		{Field: "empty", Value: "", Accept: true, Outcome: OutcomeAgreed},
		{Field: "refused", Value: "x", Outcome: OutcomeAgreed},
		{Field: "changed", Value: "x", Accept: true, Outcome: OutcomeNotReadBack},
		{Field: "unread", Value: "x", Accept: true, Outcome: OutcomeAgreed, Unread: true},
		{Field: "others", Value: "x", Accept: true, Outcome: OutcomeOtherFields},
	}
	if got := ConfirmedFields(ps); !slices.Equal(got, []string{"good"}) {
		t.Errorf("confirmed: %v", got)
	}
}

func TestWrittenFields(t *testing.T) {
	entry := &Result{Status: StatusOK, Steps: []string{"add", "read-back"}, Generated: []string{"name"},
		Sample: map[string]any{"name": "a", "descr": "b", "description": "", "other": "default"}}
	if got := WrittenFields(entry); !slices.Equal(got, []string{"name", "descr"}) {
		t.Errorf("entry: %v", got)
	}
	settings := &Result{Status: StatusOK, Steps: []string{"set"}, Sample: map[string]any{"general": map[string]any{"enabled": "1"}}}
	if got := WrittenFields(settings); !slices.Equal(got, []string{"general.enabled"}) {
		t.Errorf("settings: %v", got)
	}
	entry.Status = StatusMismatch
	if got := WrittenFields(entry); got != nil {
		t.Errorf("failed cycle: %v", got)
	}
}
