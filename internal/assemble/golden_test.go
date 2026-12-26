// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package assemble

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/capability"
	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
	"github.com/pipiobjo/opnsense-api-spec/internal/openapi"
	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
)

// go test ./internal/assemble -run Golden -update   rewrites testdata/golden
var (
	update = flag.Bool("update", false, "rewrite golden files")
	// final releases only: their catalogs no longer change
	goldenReleases = flag.String("golden-releases", "25.7.10,26.1.10,26.7.7", "releases written by -update")
)

const srcRoot = "../../.cache/src"

// sources returns the extracted core+plugins trees that carry attribution
// (written by `opnsense-api-spec fetch|build -plugins`).
func sources(t *testing.T) map[string]string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(srcRoot, "*", "core+plugins", OwnersFile))
	out := map[string]string{}
	for _, p := range m {
		dir := filepath.Dir(p)
		out[filepath.Base(filepath.Dir(dir))] = dir
	}
	return out
}

func load(t *testing.T, dir string) *ir.Release {
	t.Helper()
	owners, err := ReadOwners(dir)
	if err != nil {
		t.Fatal(err)
	}
	var meta ir.Release
	raw, err := os.ReadFile(filepath.Join(dir, ".release.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	rel, err := Release(dir, owners, meta)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// missing skips a test whose inputs are not there, or fails it when
// GOLDEN_REQUIRED=1 (CI fetches the golden releases first, so a skip there
// would be a silent pass).
func missing(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("GOLDEN_REQUIRED") == "1" {
		t.Fatal(why + " (GOLDEN_REQUIRED=1)")
	}
	t.Skip(why)
}

// The same sources and generator must give byte-identical outputs.
func TestDeterminism(t *testing.T) {
	src := sources(t)
	if len(src) == 0 {
		missing(t, "no extracted sources with attribution in .cache/src")
	}
	var names []string
	for n := range src {
		names = append(names, n)
	}
	sort.Strings(names)
	dir := src[names[len(names)-1]]
	a, b := load(t, dir), load(t, dir)
	if !bytes.Equal(encode(t, a), encode(t, b)) {
		t.Error("IR differs between two builds")
	}
	da, _ := openapi.Render(a)
	db, _ := openapi.Render(b)
	if !bytes.Equal(encode(t, da), encode(t, db)) {
		t.Error("OpenAPI document differs between two builds")
	}
	fa, fb := fragment.Split(a), fragment.Split(b)
	for i := range fa {
		if fa[i].Hash() != fb[i].Hash() {
			t.Errorf("fragment %s: hash differs between two builds", fa[i].Package)
		}
	}
}

// Golden fragment hashes of final releases: a generator change that alters
// the derived API of an existing release shows up here, per package.
func TestGolden(t *testing.T) {
	src := sources(t)
	files, _ := filepath.Glob("testdata/golden/*.json")
	if *update {
		for _, rel := range strings.Split(*goldenReleases, ",") {
			dir, ok := src[rel]
			if !ok {
				t.Fatalf("no extracted sources for %s; run a build with -plugins first", rel)
			}
			r := load(t, dir)
			hashes := map[string]string{}
			for _, f := range fragment.Split(r) {
				hashes[f.Package] = f.Hash()
			}
			var old struct {
				Generator string            `json:"generator"`
				Fragments map[string]string `json:"fragments"`
			}
			if raw, err := os.ReadFile(filepath.Join("testdata/golden", rel+".json")); err == nil {
				if err := json.Unmarshal(raw, &old); err != nil {
					t.Fatal(err)
				}
				if msg := generatorRule(old.Generator, ir.GeneratorVersion, !maps.Equal(old.Fragments, hashes)); msg != "" {
					t.Fatalf("%s: %s", rel, msg)
				}
			}
			golden := map[string]any{"release": rel, "generator": ir.GeneratorVersion,
				"catalog_sha256": r.CatalogSHA256, "fragments": hashes}
			if err := os.MkdirAll("testdata/golden", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join("testdata/golden", rel+".json"), encode(t, golden), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Skip("golden files rewritten")
	}
	if len(files) == 0 {
		missing(t, "no golden files")
	}
	for _, gf := range files {
		rel := strings.TrimSuffix(filepath.Base(gf), ".json")
		t.Run(rel, func(t *testing.T) {
			dir, ok := src[rel]
			if !ok {
				missing(t, "sources for "+rel+" not extracted")
			}
			var golden struct {
				Catalog   string            `json:"catalog_sha256"`
				Generator string            `json:"generator"`
				Fragments map[string]string `json:"fragments"`
			}
			raw, _ := os.ReadFile(gf)
			if err := json.Unmarshal(raw, &golden); err != nil {
				t.Fatal(err)
			}
			r := load(t, dir)
			if r.CatalogSHA256 != golden.Catalog {
				missing(t, fmt.Sprintf("sources are from another catalog state (%s), golden is %s", r.CatalogSHA256[:12], golden.Catalog[:12]))
			}
			got := map[string]string{}
			for _, f := range fragment.Split(r) {
				got[f.Package] = f.Hash()
			}
			for pkg, want := range golden.Fragments {
				if got[pkg] != want {
					t.Errorf("%s: fragment hash %s, golden %s (derived API changed)", pkg, got[pkg], want)
				}
			}
			for pkg := range got {
				if _, ok := golden.Fragments[pkg]; !ok {
					t.Errorf("%s: new fragment not in golden file", pkg)
				}
			}
			if msg := generatorRule(golden.Generator, ir.GeneratorVersion, !maps.Equal(golden.Fragments, got)); msg != "" {
				t.Error(msg)
			}
		})
	}
}

// generatorRule: a changed derived API needs a newer GeneratorVersion than
// the one the golden file was written with, otherwise two different
// outputs carry the same version and the pipeline does not rebuild older
// releases (review 2026-11-24, ARC-4). Returns "" when the rule holds.
func generatorRule(golden, current string, changed bool) string {
	if !changed {
		return ""
	}
	if pkgrepo.CompareVersions(current, golden) <= 0 {
		return fmt.Sprintf("derived API changed but GeneratorVersion %s is not newer than the golden files' %s: bump it in internal/ir/ir.go, then run -update", current, golden)
	}
	return ""
}

// Claim (ARC-4): a changed derived API without a newer generator version
// fails; a newer version or no change passes.
func TestGeneratorRule(t *testing.T) {
	for _, c := range []struct {
		golden, current string
		changed, ok     bool
	}{
		{"0.9.4", "0.9.4", true, false},
		{"0.9.4", "0.9.3", true, false},
		{"0.9.4", "0.10.0", true, true}, // numeric, not text order
		{"0.9.4", "0.9.4", false, true},
	} {
		if got := generatorRule(c.golden, c.current, c.changed) == ""; got != c.ok {
			t.Errorf("%+v: ok = %v", c, got)
		}
	}
}

// Write-side conversion on real sources (golden releases): models that
// save through their own code and field types that convert on write are
// marked; plain models and fields are not. Expected marks per release are
// facts of these final releases, checked against the PHP sources once.
func TestWriteSideOnRealSources(t *testing.T) {
	src := sources(t)
	want := map[string]struct {
		saveModels []string // model classes with custom-save
		saveArrays []string // "<model class> <array name>" with custom-save
	}{
		// from grep "function (init|serializeToConfig)" in the sources, 2026-11-17
		"25.7.10": {[]string{`OPNsense\Bind\Domain`, `OPNsense\Core\InitialSetup`, `OPNsense\Dnsmasq\Dnsmasq`, `OPNsense\ProxySSO\ProxySSO`}, nil},
		"26.1.10": {[]string{`OPNsense\Bind\Domain`, `OPNsense\Core\InitialSetup`, `OPNsense\Dnsmasq\Dnsmasq`, `OPNsense\ProxySSO\ProxySSO`}, nil},
		"26.7.7": {[]string{`OPNsense\Bind\Domain`, `OPNsense\Firewall\Filter`, `OPNsense\Interfaces\NetworkInterface`, `OPNsense\Quagga\General`,
			`OPNsense\Core\InitialSetup`, `OPNsense\Dnsmasq\Dnsmasq`, `OPNsense\ProxySSO\ProxySSO`},
			[]string{`OPNsense\Interfaces\NetworkInterface interface`}},
	}
	tested := 0
	for rel, w := range want {
		dir, ok := src[rel]
		if !ok {
			continue
		}
		tested++
		r := load(t, dir)
		saved := map[string]bool{}
		arrays := map[string]bool{}
		writeTypes := map[string]bool{}
		writeRules := map[string]map[string]bool{} // field type -> Write values seen
		for _, m := range r.Models {
			for _, g := range m.Gaps {
				if g.Code == gap.CustomSave {
					saved[m.Class] = true
				}
			}
			var walk func(n *model.Node)
			walk = func(n *model.Node) {
				for _, g := range n.Gaps {
					switch {
					case g.Code == gap.CustomSave && n.Kind == model.KindArray:
						arrays[m.Class+" "+n.Name] = true
					case g.Code == gap.CustomWrite:
						writeTypes[strings.TrimPrefix(n.Type, `.\`)] = true
					}
				}
				if n.Kind == model.KindField {
					typ := strings.TrimPrefix(n.Type, `.\`)
					if writeRules[typ] == nil {
						writeRules[typ] = map[string]bool{}
					}
					w := ""
					if n.Rules != nil {
						w = n.Rules.Write
					}
					writeRules[typ][w] = true
				}
				for _, c := range n.Children {
					walk(c)
				}
			}
			walk(m.Root)
		}
		for _, c := range w.saveModels {
			if !saved[c] {
				t.Errorf("%s: %s not marked custom-save", rel, c)
			}
		}
		for _, a := range w.saveArrays {
			if !arrays[a] {
				t.Errorf("%s: entry list %s not marked custom-save", rel, a)
			}
		}
		if len(saved) != len(w.saveModels) {
			t.Errorf("%s: models marked custom-save %v, want exactly %v", rel, saved, w.saveModels)
		}
		// converting field types: one the data cannot describe stays
		// custom-write; the core normalizers are described (Write), every
		// field of the type alike; plain types never convert
		if !writeTypes["StoreB64Field"] {
			t.Errorf("%s: field type StoreB64Field not marked custom-write", rel)
		}
		for typ, w := range map[string]string{"MacAddressField": model.WriteTrim, "NetworkField": model.WriteLowerTrim} { // (two classes are named HostnameField)
			if writeTypes[typ] || len(writeRules[typ]) != 1 || !writeRules[typ][w] {
				t.Errorf("%s: field type %s: custom-write %v, write rules %v; want only %q", rel, typ, writeTypes[typ], writeRules[typ], w)
			}
		}
		for _, typ := range []string{"TextField", "BooleanField", "IntegerField", "OptionField"} {
			if writeTypes[typ] {
				t.Errorf("%s: plain field type %s marked custom-write", rel, typ)
			}
		}
	}
	if tested == 0 {
		missing(t, "no golden release sources in .cache/src")
	}
}

// TestGoldenDataValidates: the capability data built from a real release
// (26.7.7, every package) passes the format's JSON Schema, as catalog.sh
// build requires. The schema once lacked relations to configuration lists
// (config instead of source and items, from generator 0.44.0): only a
// build from real data showed it.
func TestGoldenDataValidates(t *testing.T) {
	const rel = "26.7.7"
	dir, ok := sources(t)[rel]
	if !ok {
		missing(t, "sources for "+rel+" not extracted")
	}
	r := load(t, dir)
	frags := fragment.Split(r)
	dist := t.TempDir()
	write := func(p string, v any) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dist, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dist, p), encode(t, v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range frags {
		write(filepath.Join("fragments", f.Package, f.Hash()+".ir.json"), f)
	}
	c := fragment.Compose(r, frags, fragment.Final)
	write(filepath.Join(rel, "compositions", c.ID()+".json"), c)
	cat, docs, err := capability.Build(dist)
	if err != nil {
		t.Fatal(err)
	}
	if err := capability.Validate(cat, docs); err != nil {
		t.Fatal(err)
	}
	if len(docs["opnsense"].Resources) < 100 {
		t.Errorf("only %d core resources: the build read too little", len(docs["opnsense"].Resources))
	}
}
