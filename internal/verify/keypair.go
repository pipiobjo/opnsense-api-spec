// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
)

// Placeholders of samples.json for a key pair made for the run: a private key
// does not belong into a repository, not even one for a test. The report names
// the placeholders too, so that it does not differ between runs.
const (
	madePrivateKey = "@rsa-private"
	madePublicKey  = "@rsa-public"
)

var keyPair = sync.OnceValues(func() (private, public string) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", ""
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", ""
	}
	text := func(kind string, der []byte) string {
		return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})))
	}
	return text("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), text("PUBLIC KEY", pub)
})

// made replaces a placeholder by the key it stands for.
func made(v string) string {
	switch v {
	case madePrivateKey:
		private, _ := keyPair()
		return private
	case madePublicKey:
		_, public := keyPair()
		return public
	}
	return v
}

// unmade is the reverse, for the report.
func unmade(v string) string {
	private, public := keyPair()
	switch strings.TrimSpace(v) {
	case "":
	case private:
		return madePrivateKey
	case public:
		return madePublicKey
	}
	return v
}
