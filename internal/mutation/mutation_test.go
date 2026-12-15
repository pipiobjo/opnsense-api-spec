// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package mutation keeps the proof that the most important checks can
// fail (requirement Q1). Each case breaks one rule in the source and runs
// the test that guards it; the test must fail. The source files are not
// touched: the broken copy is given to the compiler with go's -overlay.
package mutation

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type mutant struct {
	name     string // the rule that is broken
	file     string // relative to the module root
	from, to string // exact text, must occur once in file
	pkg      string // package with the guarding test
	test     string // -run pattern
}

// The checks whose silent loss would hurt most: trust in the inputs (S1),
// the contract test's verdicts (S4, S8), the version order (S5) and the
// rule that nothing is guessed (S2).
var mutants = []mutant{
	{"hand-written item actions stay untyped", "internal/controller/controller.go",
		"			if len(a.Calls) == 0 {\n				if bc, ok := legacyCall(name, fbody); ok {",
		"			if false && len(a.Calls) == 0 {\n				if bc, ok := legacyCall(name, fbody); ok {",
		"./internal/controller/", "^TestLegacyItemActions$"},
	{"an add without uuid in its answer is not marked", "internal/controller/legacy.go",
		"NoID: !legacyUUIDRe.MatchString(body)}, true",
		"NoID: false}, true",
		"./internal/controller/", "^TestLegacyItemActions$"},
	{"the contract test loses an add without uuid", "internal/verify/write.go",
		"		if out[\"result\"] == \"saved\" && before != nil {",
		"		if out[\"result\"] == \"saved\" && before != nil && false {",
		"./internal/verify/", "^TestWriteCycleAddWithoutID$"},
	{"an odd answer of a custom-logic set fails the probe", "internal/verify/probe.go",
		"c == gap.CustomSave || odd && c == gap.CustomLogic",
		"c == gap.CustomSave || false && odd && c == gap.CustomLogic",
		"./internal/verify/", "^TestProbeOddAnswer$"},
	{"an odd answer is taken for a known gap without custom-logic", "internal/verify/probe.go",
		"c == gap.CustomSave || odd && c == gap.CustomLogic",
		"c == gap.CustomSave || odd",
		"./internal/verify/", "^TestProbeOddAnswer$"},
	{"a delete refused after the update is not tried again", "internal/verify/write.go",
		"&& changedField != \"\" && !gap.Has(f.del.Gaps, gap.ResultNotReturned) {",
		"&& changedField != \"\" && false {",
		"./internal/verify/", "^TestWriteCycleDeleteAfterWriteBack$"},
	{"a hand-written add with another answer than saved is typed", "internal/controller/legacy.go",
		"legacySaveRe.MatchString(body) && legacySavedRe.MatchString(body) {\n			return BaseCall{Func: \"addBase\"",
		"legacySaveRe.MatchString(body) {\n			return BaseCall{Func: \"addBase\"",
		"./internal/controller/", "^TestLegacyItemActions$"},
	{"write-back ignores the current values of the other fields", "internal/verify/probe.go",
		"				vals[q] = wireString(lookup(cur, q))\n",
		"				vals[q] = back[q]\n				_ = cur\n",
		"./internal/verify/", "^TestRestoreCoupledFields$"},
	{"catalog signature not checked", "internal/pkgrepo/verify.go",
		"if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, msg[:], cat.Signature); err != nil {",
		"if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, msg[:], cat.Signature); err != nil && false {",
		"./internal/pkgrepo/", "^TestVerifyCatalog"},
	{"revoked key accepted for any series", "internal/pkgrepo/verify.go",
		`if key.RevokedIn == "" || ser == "" || CompareVersions(ser, key.RevokedIn) >= 0 {`,
		`if false {`,
		"./internal/pkgrepo/", "^TestVerifyCatalogRevokedKeyOnlyForOlderSeries$"},
	{"package checksum not compared", "internal/pkgrepo/verify.go",
		`if got := "2$" + encodePkgBase32(h[:]); got != sum {`,
		`if got := "2$" + encodePkgBase32(h[:]); got != sum && false {`,
		"./internal/pkgrepo/", "^TestVerifyPackage$"},
	{"hotfix revision compared as text", "internal/pkgrepo/pkgrepo.go",
		"return comparePart(reva, revb)",
		"return strings.Compare(reva, revb)",
		"./internal/pkgrepo/", "^TestCompareVersions$"},
	{"release name from the unsigned mirror listing not checked", "internal/pkgrepo/pkgrepo.go",
		"return releaseRe.MatchString(v) && (",
		"return true || (",
		"./internal/pkgrepo/", "^TestValidRelease$"},
	{"a plain add or del is no helper call", "internal/ir/ir.go",
		`|| bc.Func == a.Name+"Base" ||`, `||`,
		"./internal/ir/", "^TestClassify$"},
	{"setBaseHook is not named as own code", "internal/ir/ir.go",
		`slices.Contains(c.Hooks, "setBaseHook") && !gap`, `false && !gap`,
		"./internal/ir/", "^TestSetBaseHookIsCustomLogic$"},
	{"an add that calls its set is not read", "internal/controller/controller.go",
		"bc.Func, bc.Direct = \"addBase\", false", "return",
		"./internal/controller/", "^TestLegacyItemActions$"},
	{"a refused set is a known gap everywhere", "internal/verify/write.go",
		"return c == gap.CustomLogic || c == gap.CustomSave }", "return true }",
		"./internal/verify/", "^TestWriteCycleSetRefusedByOwnCode$"},
	{"an ordinary value is predicted where a limit is not evaluated", "internal/verify/probe.go",
		"if !open && !slices", "_ = open\n	if !slices",
		"./internal/verify/", "^TestProbesFromClaims$"},
	{"a sample is not used", "internal/verify/write.go",
		"	w.applySample(f, tmpl, body, extra, depth, res)\n", "",
		"./internal/verify/", "^TestApplySample$"},
	{"the empty value confirms a field", "internal/verify/confirmed.go",
		`p.Accept && p.Value != "" &&`, `p.Accept &&`,
		"./internal/verify/", "^TestConfirmedFields$"},
	{"a value not compared on read confirms a field", "internal/verify/confirmed.go",
		` && !p.Unread {`, ` {`,
		"./internal/verify/", "^TestConfirmedFields$"},
	{"entries stored by own code count as a form", "internal/capability/capability.go",
		" && m.Root != nil && !hasList(m.Root)", " && m.Root != nil",
		"./internal/capability/", "^TestFormOnly$"},
	{"a form kept in memory counts as written", "internal/capability/overview.go",
		"	case noConfig:\n", "	case noConfig && false:\n",
		"./internal/capability/", "^TestOverviewLevels$"},
	{"string field type not checked", "internal/verify/read.go",
		`typeErr(p, "string", val)`,
		`_ = val`,
		"./internal/verify/", "^TestCompareNodeTypeErrors$"},
	{"missing field explained by a subset gap", "internal/verify/read.go",
		"section: ch.Kind != model.KindField,",
		"section: true,",
		"./internal/verify/", "^TestKnownGapSubsetOnlyExplainsSections$"},
	{"missing root key explained by a gap", "internal/verify/read.go",
		`if r.rootMissing && e.Wrapper != "" {`,
		`if false {`,
		"./internal/verify/", "^TestRootKeyIsData$"},
	{"own settings action gets the generic key (a guess)", "internal/ir/ir.go",
		"e.Wrapper = ownKey(a, c)",
		"e.Wrapper = c.ModelName",
		"./internal/ir/", "^TestOwnActionWrapper$"},
	{"accepted entry ignores its match", "internal/verify/accepted.go",
		`if a.Match == "" {`,
		`if true {`,
		"./internal/verify/", "^TestApplyAcceptedMatchAndUnused$"},
	{"test instance host compared as text (userinfo hides the real host)", "internal/verify/client.go",
		"slices.Contains(allowed, u.Hostname())",
		"slices.ContainsFunc(allowed, func(h string) bool { return strings.HasPrefix(base, \"https://\"+h+\":\") })",
		"./internal/verify/", "^TestNewClientRefusesOtherHosts$"},
	{"settings set writes the current value back (a set that ignores the payload passes)", "internal/verify/settings.go",
		"for _, cand := range otherValues(f.node, f.value) {",
		"for _, cand := range []string{f.value} {",
		"./internal/verify/", "^TestSettingsWriteBack$"},
	{"list order not compared after the write", "internal/verify/writeprops.go",
		"if !slices.Equal(got, pair) {",
		"if false {",
		"./internal/verify/", "^TestWriteCycleListOrderAndWriteOnly$"},
	{"golden hashes change without a generator bump", "internal/assemble/golden_test.go",
		"if pkgrepo.CompareVersions(current, golden) <= 0 {",
		"if pkgrepo.CompareVersions(current, golden) < 0 {",
		"./internal/assemble/", "^TestGeneratorRule$"},
	{"a mismatch does not fail the run", "internal/verify/status.go",
		"func (s Status) Failed() bool { return s == StatusMismatch || s == StatusError }",
		"func (s Status) Failed() bool { return s == StatusError }",
		"./internal/verify/", "^TestFailureRule$"},
	{"a probe the firewall rejects on its own counts as agreed", "internal/verify/probe.go",
		"return map[bool]Outcome{true: OutcomeContradicted, false: OutcomeAgreed}[p.Accept]",
		"return OutcomeAgreed",
		"./internal/verify/", "^TestProbeRunContradictions$"},
	{"a probe predicted rejected but saved counts as agreed", "internal/verify/probe.go",
		"case b.saved:\n\t\t\tp.Outcome = OutcomeContradicted",
		"case b.saved:\n\t\t\tp.Outcome = OutcomeAgreed",
		"./internal/verify/", "^TestProbeRunContradictions$"},
	{"an accepted probe not read back", "internal/verify/probe.go",
		"case !sameValue(n.Limits().Stored(p.Value), s):",
		"case false:",
		"./internal/verify/", "^TestProbeRunContradictions$"},
	{"a hotfix suffix may start with a dot (26.1.b counts as 26.1)", "internal/pkgrepo/pkgrepo.go",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)[^0-9.]`)",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)[^0-9]`)",
		"./internal/pkgrepo/", "^TestCoreMatchesRelease$"},
	{"only the known hotfix names count", "internal/pkgrepo/pkgrepo.go",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)[^0-9.]`)",
		"regexp.MustCompile(`^(\\d+(?:\\.\\d+)*)[p_]`)",
		"./internal/pkgrepo/", "^TestCoreMatchesRelease$"},
	{"an overridden setAction stores as if the generic one did", "internal/ir/ir.go",
		"				if a.Name == \"set\" {\n\t\t\t\t\t// e.g. os-tor",
		"				if false {\n\t\t\t\t\t// e.g. os-tor",
		"./internal/ir/", "^TestClassify"},
	{"a stored default that is no option written back as empty", "internal/verify/probe.go",
		"case v == \"\" && gap.Has(f.node.Gaps, gap.InvalidDefault):",
		"case false:",
		"./internal/verify/", "^TestProbeRunInvalidDefault$"},
	{"core lists not used for prerequisites when the core is not tested", "internal/verify/write.go",
		"	withCore[ir.CorePackage] = true\n",
		"	_ = ir.CorePackage\n",
		"./internal/verify/", "^TestWriteCyclePrerequisiteFromTheCoreWhenItIsNotTested$"},
	{"package tested on two VMs merged without error", "internal/groups/merge.go",
		"if j, ok := by[pk]; ok {",
		"if j, ok := by[pk]; ok && false {",
		"./internal/groups/", "^TestMerge$"},
	{"plugins that need each other split over VMs", "internal/groups/groups.go",
		"			union(from, to)\n",
		"			_ = union\n",
		"./internal/groups/", "^TestMake$"},
	{"together list of the groups file ignored", "internal/groups/groups.go",
		"			union(have[0], p)\n",
		"			_ = p\n",
		"./internal/groups/", "^TestMakeNamedGroups$"},
	{"a class with own checks leaves no gap", "internal/model/validation.go",
		"unknown = append(unknown, fmt.Sprintf(\"%s (own checks)\", t.baseName(c)))",
		"_ = c",
		"./internal/model/", "^TestValidation$"},
	{"a class that replaces its parent's checks keeps the parent's rules", "internal/model/validation.go",
		"\t\t\tparentRules = false\n",
		"\t\t\t_ = parentRules\n",
		"./internal/model/", "^TestValidation$"},
	{"a form nobody reviewed yields rules without the mark", "internal/model/validation.go",
		"} else if ck.forms[form] == \"\" {",
		"} else if false {",
		"./internal/model/", "^TestValidation$"},
	{"a setting without setter kept as a claim", "internal/model/validation.go",
		"if !t.hasSetter(chain, k) {",
		"if false {",
		"./internal/model/", "^TestValidation$"},
	{"no context searched for a field a rule over several fields refuses", "internal/verify/probe.go",
		"refusedValue, ok := firstRefused(done, p)",
		"refusedValue, ok := \"\", false",
		"./internal/verify/", "^TestProbeRunContext$"},
	{"a context is not extended by a second field", "internal/verify/probe.go",
		"bases := append([]map[string]string{{}}, *tried...)",
		"bases := []map[string]string{{}}",
		"./internal/verify/", "^TestProbeRunContextOnTopOfAnother$"},
	{"a forbidden prefix length predicted accepted", "internal/verify/formats.go",
		"add(ClaimNetmask, n, false)",
		"add(ClaimNetmask, n, true)",
		"./internal/verify/", "^TestProbesFromClaims$"},
	{"limits of an unconfirmed unreviewed form published", "internal/capability/capability.go",
		"if f.Limits != nil && !d.confirmed(f.Limits.Unreviewed) {",
		"if false {",
		"./internal/capability/", "^TestUnreviewedFormLimits$"},
	{"a form confirmed although a claim was never judged on the firewall", "internal/verify/evidence.go",
		"if e.Agreed[c] == 0 {",
		"if e.Agreed[c] < 0 {",
		"./internal/verify/", "^TestFormEvidenceConfirmed$"},
	{"a contradiction on an unreviewed form fails the run instead of refuting the form", "internal/verify/probe.go",
		"} else if len(p.Forms) > 0 && p.Outcome == OutcomeContradicted {",
		"} else if false {",
		"./internal/verify/", "^TestProbeRunRefutesUnreviewedForm$"},
	{"a value read back otherwise refutes an unreviewed form", "internal/verify/probe.go",
		"} else if len(p.Forms) > 0 && p.Outcome == OutcomeContradicted {",
		"} else if len(p.Forms) > 0 && (p.Outcome == OutcomeContradicted || p.Outcome == OutcomeNotReadBack) {",
		"./internal/verify/", "^TestProbeRunNotReadBackDoesNotRefuteForm$"},
	{"a refuted form not reported to the watchdog", "internal/pipeline/fragments.go",
		"if st := r.Verified.UnreviewedForms[f]; strings.HasPrefix(st, refutedPrefix) {",
		"if st := r.Verified.UnreviewedForms[f]; false && st != \"\" {",
		"./internal/pipeline/", "^TestSetRefutedForms$"},
	{"read back compared without the stored case", "internal/verify/probe.go",
		"case !sameValue(n.Limits().Stored(p.Value), s):",
		"case !sameValue(p.Value, s):",
		"./internal/verify/", "^TestCaseProbe$"},
	{"the write conversion not applied to the stored value", "internal/model/limits.go",
		"	case WriteLowerTrim:\n\t\tv = strings.Trim(asciiLower(v), phpSpace)\n",
		"	case WriteLowerTrim:\n",
		"./internal/model/", "^TestStoredWrite$"},
	{"a value the firewall must fill in may stay empty", "internal/verify/probe.go",
		"defaultConverted(n) && p.Claim != ClaimFillsEmpty {",
		"defaultConverted(n) {",
		"./internal/verify/", "^TestEmptyFilledProbe$"},
	{"a converted value counts as stored as sent beside the filled one", "internal/model/fieldclass.go",
		"if end < 0 || !fillElseRe.MatchString(body[end+1:]) {",
		"if end < 0 {",
		"./internal/model/", "^TestEmptyFilled$"},
	{"a setValue form nobody reviewed is described as a known conversion", "internal/model/model.go",
		"		case !ok || !known:\n",
		"		case !ok && (known || !known):\n",
		"./internal/model/", "^TestWriteRule$"},
	{"a field type without reviewed forms is described as storing what it is sent", "internal/model/model.go",
		"		case !ok || !known:\n",
		"		case false && ok && known:\n",
		"./internal/assemble/", "^TestWriteSideOnRealSources$"},
	{"two conversions in one chain described as one", "internal/model/model.go",
		"		case r.write != \"\" && rule != \"\":\n",
		"		case false:\n",
		"./internal/model/", "^TestWriteRule$"},
	{"no probe for the write conversion", "internal/verify/probe.go",
		"			add(ClaimWrite, v, true)\n",
		"			_ = v\n",
		"./internal/verify/", "^TestWriteProbe$"},
	{"the settings change is not recorded as a sample", "internal/verify/settings.go",
		"\t\tassign(r.Sample, path, val)\n",
		"",
		"./internal/verify/", "^TestSettingsWriteBack$"},
	{"a relation's filters are not published", "internal/model/model.go",
		"							rel.Filters = append(rel.Filters, Filter{Field: f.XMLName.Local, PHP: php, Pattern: goPat})\n",
		"							_, _ = php, goPat\n",
		"./internal/model/", "^TestLoadAllFixture$"},
	{"a key a get action adds is a difference", "internal/verify/read.go",
		"			r.diffs = withoutAdds(r.diffs, e.ModelPath, e.Adds)\n",
		"",
		"./internal/verify/", "^TestItemGetAdds$"},
	{"settings are written after the entry cycles saved their models", "internal/verify/verify.go",
		"		rep.Results = append(rep.Results, settingsWriteBacks(c, rel, models, packages)...)\n\t\trep.Results = append(rep.Results, writeCycles(c, rel, models, packages)...)\n",
		"		rep.Results = append(rep.Results, writeCycles(c, rel, models, packages)...)\n\t\trep.Results = append(rep.Results, settingsWriteBacks(c, rel, models, packages)...)\n",
		"./internal/verify/", "^TestSettingsWrittenOnAFreshModel$"},
	{"the service class is not parsed", "internal/controller/controller.go",
		"			default:\n\t\t\t\tcl.ServiceClass = class\n",
		"			default:\n\t\t\t\t_ = class\n",
		"./internal/controller/", "^TestParseServiceClass$"},
	{"the module's service activates every model", "internal/ir/ir.go",
		"				if svc := serviceOf[strings.ToLower(e.Model)]; e.Apply == \"\" && len(svc) == 1 {\n",
		"				if svc := serviceOf[strings.ToLower(e.Model)]; false && len(svc) == 1 {\n",
		"./internal/ir/", "^TestApplyFromServiceClass$"},
	{"no further service action is derived", "internal/ir/ir.go",
		"		if roots[name] || strings.HasPrefix(name, \"reconfigure\") && roots[strings.TrimPrefix(name, \"reconfigure\")] {\n",
		"		if name == \"\" {\n",
		"./internal/ir/", "^TestApplyFromServiceClass$"},
	{"a field a get action overwrites counts as an add", "internal/ir/ir.go",
		"		if !slices.ContainsFunc(n.Children, func(c *model.Node) bool { return c.Name == k }) {\n",
		"		if true {\n",
		"./internal/ir/", "^TestAddsAreNotFields$"},
	{"the keys a get action adds are not derived", "internal/controller/controller.go",
		"				a.Adds = getAdds(fbody)\n",
		"",
		"./internal/controller/", "^TestParseGetAdds$"},
	{"ChangeCase not published", "internal/model/validation.go",
		"	l.Case = c\n",
		"	_ = c\n",
		"./internal/model/", "^TestLiveChecks$"},
	{"pattern checked before the case change", "internal/model/limits.go",
		"	v = l.Stored(v)\n",
		"",
		"./internal/model/", "^TestTextAccepts$"},
	{"a class whose __toString BaseModel checks keeps its rules", "internal/model/validation.go",
		"				return c, m + \"()\", true\n",
		"				return \"\", \"\", false\n",
		"./internal/model/", "^TestChecksOther$"},
	{"no values built from the pattern (published patterns no probe tries)", "internal/verify/probe.go",
		"for _, v := range examples(l.Pattern) {",
		"for _, v := range examples(l.Pattern)[:0] {",
		"./internal/verify/", "^TestEveryClaimProbed$"},
	{"no refused value one character away", "internal/verify/probe.go",
		"for _, v := range mutations(yes) {",
		"for _, v := range mutations(yes)[:0] {",
		"./internal/verify/", "^TestEveryClaimProbed$"},
	{"values a class offers fewer of than it accepts claimed as offered", "internal/model/validation.go",
		"!s.n.StaticOptions() && !s.t.readChangedBelow(s.chain, s.class) {",
		"!s.n.StaticOptions() {",
		"./internal/model/", "^TestLiveChecks$"},
	{"a complete option list claimed as offered by the firewall", "internal/model/validation.go",
		"if s.n.Shape == ShapeSelect && !s.n.StaticOptions() &&",
		"if s.n.Shape == ShapeSelect &&",
		"./internal/model/", "^TestLiveChecks$"},
	{"a key the firewall does not offer predicted accepted", "internal/verify/probe.go",
		"add(ClaimNotOffered, notAnOption, false)",
		"add(ClaimNotOffered, notAnOption, true)",
		"./internal/verify/", "^TestProbesFromClaims$"},
	{"the offered keys not published with the verdicts", "internal/capability/capability.go",
		"\t\t\t\tv.Offered = append(v.Offered, k)\n",
		"\t\t\t\t_ = k\n",
		"./internal/capability/", "^TestOfferedVerdicts$"},
	{"inherited controller of another package not a dependency", "internal/groups/groups.go",
		`add(e.Package, o, "controller "`,
		`_, _ = o, ("controller "`,
		"./internal/groups/", "^TestDependencies$"},
}

// Claim (Q1): every check in the table above fails when its rule is
// removed. A mutant that survives means the test lost its power; an
// anchor that no longer matches means the code changed and the table must
// follow it (the failure says which).
func TestMutantsAreKilled(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go test once per mutant")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	gobin := filepath.Join(os.Getenv("GOROOT"), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		gobin = "go"
	}
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join(root, m.file))
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(src), m.from); n != 1 {
				t.Fatalf("anchor found %d times in %s (want 1); update the mutant to the current code: %q", n, m.file, m.from)
			}
			dir := t.TempDir()
			mutated := filepath.Join(dir, filepath.Base(m.file))
			if err := os.WriteFile(mutated, []byte(strings.Replace(string(src), m.from, m.to, 1)), 0o644); err != nil {
				t.Fatal(err)
			}
			overlay, _ := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, m.file): mutated}})
			ov := filepath.Join(dir, "overlay.json")
			if err := os.WriteFile(ov, overlay, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(gobin, "test", "-count=1", "-overlay", ov, "-run", m.test, m.pkg)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOFLAGS=")
			out, err := cmd.CombinedOutput()
			switch {
			case err == nil:
				t.Errorf("mutant survived: %s still passes with %q", m.test, m.to)
			case strings.Contains(string(out), "[build failed]") || strings.Contains(string(out), "[setup failed]"):
				t.Errorf("mutant does not compile; break the rule, not the build:\n%s", out)
			case !strings.Contains(string(out), "--- FAIL"):
				t.Errorf("go test failed without a failing test:\n%s", out)
			}
		})
	}
}
