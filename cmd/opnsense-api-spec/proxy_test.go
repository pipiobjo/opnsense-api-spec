// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
)

// TestProxyRefreshesCatalog: a hotfix revision changes the catalog inside
// the same snapshot. A restarted proxy must serve the new catalog, while
// versioned package files stay cached.
func TestProxyRefreshesCatalog(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	catalog := "core 26.7.9"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		hits[r.URL.Path]++
		switch r.URL.Path {
		case "/FreeBSD:15:amd64/26.7/MINT/26.7.9/latest/meta.conf":
			io.WriteString(w, catalog)
		case "/FreeBSD:15:amd64/26.7/MINT/26.7.9/latest/All/os-frr-2.1.pkg":
			io.WriteString(w, "package")
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	c := &pkgrepo.Client{BaseURL: up.URL, HTTP: up.Client()}
	dir := t.TempDir()
	get := func(h http.Handler, path string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Body.String()
	}
	const meta, pkg = "/FreeBSD:15:amd64/26.7/latest/meta.conf", "/FreeBSD:15:amd64/26.7/latest/All/os-frr-2.1.pkg"

	h := proxyHandler(c, "FreeBSD:15:amd64", "26.7", "26.7.9", dir)
	if got := get(h, meta); got != "core 26.7.9" {
		t.Fatalf("meta: %q", got)
	}
	get(h, meta)
	get(h, pkg)
	get(h, pkg)
	if n := hits["/FreeBSD:15:amd64/26.7/MINT/26.7.9/latest/meta.conf"]; n != 1 {
		t.Errorf("catalog fetched %d times within one proxy run, want 1", n)
	}

	catalog = "core 26.7.9_1" // hotfix published into the same snapshot
	h2 := proxyHandler(c, "FreeBSD:15:amd64", "26.7", "26.7.9", dir)
	if got := get(h2, meta); got != "core 26.7.9_1" {
		t.Errorf("restarted proxy served a stale catalog: %q", got)
	}
	get(h2, pkg)
	if n := hits["/FreeBSD:15:amd64/26.7/MINT/26.7.9/latest/All/os-frr-2.1.pkg"]; n != 1 {
		t.Errorf("versioned package fetched %d times, want 1 (cached)", n)
	}
	if got := get(h2, "/FreeBSD:15:amd64/26.7/latest/../../etc/passwd"); got != "404 page not found\n" {
		t.Errorf("path traversal not denied: %q", got)
	}
}

// TestProxyRefetchesRebuiltPackage: OPNsense published a rebuilt package
// under the same name (opnsense-update-26.7.10_1.pkg, 2026-12-03); the
// proxy served the cached older build and pkg in the VM refused it ("fetch
// exceeds expected package size"). A cached package must match the
// snapshot's current catalog, else it is fetched again; a mirror file
// that does not match the catalog either is refused, not served.
func TestProxyRefetchesRebuiltPackage(t *testing.T) {
	const pkgPath = "/FreeBSD:15:amd64/26.7/latest/All/opnsense-update-26.7.10_1.pkg"
	const upPkg = "/FreeBSD:15:amd64/26.7/MINT/26.7.10/latest/All/opnsense-update-26.7.10_1.pkg"
	var mu sync.Mutex
	hits := map[string]int{}
	current := "rebuilt package"
	served := current
	catalogFor := func(content string) []byte {
		sum := sha256.Sum256([]byte(content))
		line := fmt.Sprintf(`{"name":"opnsense-update","version":"26.7.10_1","repopath":"All/opnsense-update-26.7.10_1.pkg","pkgsize":%d,"sum":"%s"}`+"\n",
			len(content), hex.EncodeToString(sum[:]))
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: "packagesite.yaml", Mode: 0o644, Size: int64(len(line))})
		_, _ = tw.Write([]byte(line))
		_ = tw.Close()
		return buf.Bytes()
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		hits[r.URL.Path]++
		switch r.URL.Path {
		case "/FreeBSD:15:amd64/26.7/MINT/26.7.10/latest/packagesite.pkg":
			w.Write(catalogFor(current))
		case upPkg:
			io.WriteString(w, served)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	c := &pkgrepo.Client{BaseURL: up.URL, HTTP: up.Client(), CacheDir: t.TempDir()}
	dir := t.TempDir()
	stale := filepath.Join(dir, "latest", "All", "opnsense-update-26.7.10_1.pkg")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("older build!!"), 0o644); err != nil {
		t.Fatal(err)
	}
	get := func(h http.Handler) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, pkgPath, nil))
		return rec.Code, rec.Body.String()
	}

	h := proxyHandler(c, "FreeBSD:15:amd64", "26.7", "26.7.10", dir)
	if code, got := get(h); code != http.StatusOK || got != current {
		t.Fatalf("stale cached package: got %d %q, want the rebuilt one", code, got)
	}
	get(h)
	h2 := proxyHandler(c, "FreeBSD:15:amd64", "26.7", "26.7.10", dir)
	get(h2)
	if n := hits[upPkg]; n != 1 {
		t.Errorf("package fetched %d times, want 1 (fetched again once, then cached and matching)", n)
	}

	// the mirror serves a file the catalog does not describe: refused
	current = "newest build"
	served = "something else"
	h3 := proxyHandler(c, "FreeBSD:15:amd64", "26.7", "26.7.10", dir)
	if code, _ := get(h3); code != http.StatusBadGateway {
		t.Errorf("package that matches no catalog entry: got %d, want 502", code)
	}
}
