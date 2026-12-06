// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
)

// proxy serves the package snapshot of exactly one release to an isolated
// test VM: /<ABI>/<series>/{latest,aux}/<file> on the VM side maps to
// <mirror>/<ABI>/<series>/MINT/<release>/{latest,aux}/<file> upstream.
// Pinning the snapshot keeps the repository's core version equal to the
// installed one, which the firmware requires before installing plugins.
// Files are passed through unchanged (pkg in the VM verifies signatures
// and checksums itself) and cached on disk.
func proxy(c *pkgrepo.Client, arch, release, listen string) error {
	r, err := c.FindRelease(arch, release)
	if err != nil {
		return err
	}
	h := proxyHandler(c, r.ABI, r.Series, r.Version, filepath.Join(".cache", "proxy", r.ABI, r.Version))
	fmt.Fprintf(os.Stderr, "serving %s snapshot %s (%s) on http://%s\n", r.Series, r.Version, r.ABI, listen)
	return http.ListenAndServe(listen, h)
}

// proxyHandler serves one snapshot from cacheDir, fetching misses upstream.
// Package files (All/<name>-<version>.pkg) and sets carry their version in
// the name and stay cached across runs. A package of the latest repository
// is served only after it matched the snapshot's current catalog (size and
// checksum, pkgrepo.Package.Check), once per proxy start; one that does not
// is fetched again: OPNsense sometimes publishes a rebuilt package under
// the same name, and pkg in the VM then refuses the cached one ("fetch
// exceeds expected package size"). Without a readable catalog, or for a
// file it does not list, the cached file is served as before (pkg in the
// VM still checks it). Everything else (catalog, meta.conf, signatures of
// the catalog) changes when OPNsense publishes a hotfix revision into the
// same snapshot, so it is fetched again once per handler, i.e. once per
// proxy start; a stale catalog would install an older core than the one
// the pipeline derived (26.7.9 instead of 26.7.9_1).
func proxyHandler(c *pkgrepo.Client, abi, series, version, cacheDir string) http.Handler {
	re := regexp.MustCompile(`^/` + regexp.QuoteMeta(abi) + `/` + regexp.QuoteMeta(series) +
		`/(latest|aux)/([A-Za-z0-9._+,/-]+)$`)
	// FreeBSD base and kernel sets (signed, checked by opnsense-update) live
	// per series, not per snapshot: /<ABI>/<series>/sets/{base,kernel}-*.txz[.sig]
	setsRe := regexp.MustCompile(`^/` + regexp.QuoteMeta(abi) + `/` + regexp.QuoteMeta(series) +
		`/sets/((?:base|kernel)-[A-Za-z0-9._+-]+\.txz(?:\.sig)?)$`)
	var mu sync.Mutex // one upstream fetch at a time per file is enough here
	fresh := map[string]bool{}
	var listed map[string]pkgrepo.Package // repopath -> package of the latest repository; nil until read
	catalog := func() map[string]pkgrepo.Package {
		if listed != nil {
			return listed
		}
		listed = map[string]pkgrepo.Package{}
		cat, err := c.FetchCatalog(pkgrepo.Release{ABI: abi, Series: series, Version: version})
		if err != nil {
			fmt.Fprintf(os.Stderr, "catalog unreadable, cached packages served unchecked: %v\n", err)
			return listed
		}
		for _, p := range cat.Packages {
			listed[p.RepoPath] = p
		}
		return listed
	}
	check := func(local string, p pkgrepo.Package) error {
		data, err := os.ReadFile(local)
		if err != nil {
			return err
		}
		return p.Check(data)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		m := re.FindStringSubmatch(req.URL.Path)
		if sm := setsRe.FindStringSubmatch(req.URL.Path); m == nil && sm != nil {
			// sets: same path upstream, cached per series
			m = []string{req.URL.Path, "sets", sm[1]}
		}
		if m == nil || strings.Contains(m[2], "..") || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
			fmt.Fprintf(os.Stderr, "deny %s %s\n", req.Method, req.URL.Path)
			http.NotFound(w, req)
			return
		}
		local := filepath.Join(cacheDir, m[1], filepath.FromSlash(m[2]))
		immutable := m[1] == "sets" || strings.HasPrefix(m[2], "All/")
		mu.Lock()
		var p pkgrepo.Package
		inCatalog := false
		if m[1] == "latest" && strings.HasPrefix(m[2], "All/") && !fresh[local] {
			p, inCatalog = catalog()[m[2]]
		}
		_, err := os.Stat(local)
		stale := err != nil || (!immutable && !fresh[local])
		if !stale && inCatalog {
			if err := check(local, p); err != nil {
				fmt.Fprintf(os.Stderr, "stale %s: %v; fetching it again\n", req.URL.Path, err)
				stale = true
			}
		}
		if stale {
			up := fmt.Sprintf("%s/%s/%s/MINT/%s/%s/%s", c.BaseURL, abi, series, version, m[1], m[2])
			if m[1] == "sets" {
				up = fmt.Sprintf("%s/%s/%s/sets/%s", c.BaseURL, abi, series, m[2])
			}
			if err := download(c.HTTP, up, local); err != nil {
				mu.Unlock()
				fmt.Fprintf(os.Stderr, "miss %s: %v\n", req.URL.Path, err)
				http.NotFound(w, req)
				return
			}
			if inCatalog {
				if err := check(local, p); err != nil {
					mu.Unlock()
					fmt.Fprintf(os.Stderr, "refuse %s: the mirror's file does not match the catalog: %v\n", req.URL.Path, err)
					http.Error(w, "package does not match the catalog", http.StatusBadGateway)
					return
				}
			}
		}
		fresh[local] = true
		mu.Unlock()
		fmt.Fprintf(os.Stderr, "serve %s\n", req.URL.Path)
		http.ServeFile(w, req, local)
	})
}

func download(hc *http.Client, url, dst string) error {
	resp, err := hc.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	// proxies of parallel test VMs share this cache
	return pkgrepo.WriteAtomic(dst, resp.Body)
}
