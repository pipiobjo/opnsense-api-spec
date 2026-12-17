// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// A key pair made for the run belongs together, and the report names the
// placeholders.
func TestMadeKeyPair(t *testing.T) {
	private, public := made(madePrivateKey), made(madePublicKey)
	a, _ := pem.Decode([]byte(private))
	b, _ := pem.Decode([]byte(public))
	if a == nil || b == nil {
		t.Fatal("no PEM text")
	}
	k, err := x509.ParsePKCS1PrivateKey(a.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := x509.ParsePKIXPublicKey(b.Bytes); err != nil || !k.PublicKey.Equal(p) {
		t.Errorf("the keys do not belong together (%v)", err)
	}
	if unmade(private) != madePrivateKey || unmade(public) != madePublicKey || unmade("x") != "x" || unmade("") != "" || made("x") != "x" {
		t.Error("the report does not name the placeholders")
	}
}
