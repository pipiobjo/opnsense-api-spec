# Testing

What has to be true for the published descriptions to be right, which
test shows each part, how we know those tests can fail, and what is not
tested. Requirements (IDs F, Q, C): [requirements.md](requirements.md).
How to run everything locally: [development.md](development.md).

## What has to be true

| # | Claim | Requirement |
|---|---|---|
| S1 | Every input is authentic: package catalogs are signed by a key that chains back to the pinned OPNsense key, packages match the checksums in the signed catalog, images match two independent checksum sources. | Q2 |
| S2 | The derivation is correct and deterministic: the same inputs give byte-identical output, every rule matches what the PHP source does, and what cannot be derived is marked as a gap, never guessed. | F1, F2 |
| S3 | The published documents are valid and usable: the OpenAPI documents against the official OpenAPI 3.1 schema, the capability data against its JSON Schema, and a third-party code generator produces a client that compiles. | F3 |
| S4 | The description matches a real firewall: every endpoint of every installed plugin is read and every field's options (and an entry's defaults) match what the firewall offers, every entry list with a derivable value is written, read back and deleted, and every field of every writable object is set to values the data predicts accepted or rejected (options, single or multiple, required, boolean, integer limits, mask), with the firewall's verdict equal to the prediction and an accepted value read back as sent ([ADR 0017](adr/0017-field-probes.md)), on the newest release of each tested series ([ADR 0026](adr/0026-tested-series.md)). | F1, F2, F6, Q8 |
| S5 | Versions are told apart correctly: version order (including hotfix revisions), fragments per package version and framework, selection for a given firewall. | F2 |
| S6 | Publishing is correct: what is published is what was built and checked, with checksums, provenance and a software bill of materials, and only from a commit that passed promotion. | F4, Q2, Q7 |
| S7 | The pipeline runs unattended and tells a person only when needed. | Q4 |
| S8 | The contract test itself is trustworthy: it fails on a mismatch, a skipped check never counts as a pass, it never runs against anything but a loopback VM. | Q1, C1 |

## Test layers

| Layer | Where | Runs | Shows |
|---|---|---|---|
| Unit tests with fixtures | `internal/*/*_test.go`, fixtures in `testdata/` copied from real packages | `tools/ci/gates.sh`: every push, every promotion, every pipeline run | each derivation rule, check and helper |
| Golden releases | `internal/assemble/golden_test.go` on the real sources of 25.7.10, 26.1.10, 26.7.7 | same; `GOLDEN_REQUIRED=1` makes missing inputs fail | determinism and the hash of the derived API; a change to the output must be intended |
| Script tests | `tools/ci/alerts_test.sh`, `tools/ci/publish_test.sh`, `tools/ci/state_test.sh`, `tools/ci/catalog_test.sh`, `tools/ci/pins_test.sh`, `tools/ci/testvm_test.sh`, `tools/ci/parallel_test.sh`, `tools/ci/scorecard_test.sh`, `tools/ci/check-published_test.sh`, `tools/ci/wait-pipeline_test.sh` (main moves only when no pipeline run on it is queued or running; a run that does not end in time, or a GitHub that cannot be read, keeps main where it is), `tools/ci/merge-contract_test.sh` (the two legs of a release, core and plugins, become one result; a release keeps its previous result when a leg wrote none or the legs cannot be merged, so a core-only report never counts as the release's test; a failed check stays in the merged result; a missing coverage leg fails only where the floor is enforced), `tools/ci/resume-promotion_test.sh` (a promotion that failed only while waiting for the pipeline is re-run when a live run ends; a red dry run, another failed step, a run still going or a promotion for an older commit is left alone) | same | the issue logic of unattended operation and of the Scorecard record (one issue per check below 10, edited only when the result changes, closed at 10, reopened when it falls; a check not evaluated leaves its issue alone; an incomplete result writes nothing) (run by `gates.sh` with the switches of a live run set — `LIVE`, `STATE_ACCEPT_UNATTESTED`, `STATE_ALLOW_FEWER_VERIFIED`, `CATALOG_LIVE` — so a case that inherits the job environment fails in promote, not first in the scheduled run); the publishing plan and what the upload job accepts from it, including the provenance asset on every release it writes (fake `gh`); the check of what was published: the provenance asset required on what the run published and verified with it, older releases checked at GitHub and reported as such (fake `gh` and `curl`); the state's restore, provenance and shrinking guard, and the capability data's publishing order (fake `gh`); when a pin outside Dependabot counts as outdated (local web server as go.dev and the module proxy); the update poll of the test VM and what each slot gets (directory, ports, name, binary, lock; no two slots share one); the parallel runner with a fake VM harness (every group on its own slot, the core on exactly one, a plugin that does not install in a group or in the conflict check and a failed test fail the run, every VM torn down, also on an interrupt) |
| Fuzzing | `FuzzScan` (`internal/php`): every function of the PHP scanner on arbitrary input; no crash, and every returned index points at what it promises | the seeds on every push like a unit test; `go test -fuzz FuzzScan ./internal/php` by hand (2026-12-02: 25 million inputs in 2 minutes, nothing found) | a malformed or hostile file in a package cannot crash the generator |
| Static analysis | CodeQL (`codeql.yml`) | every push to `dev` and `main`, weekly | known insecure code patterns; findings under Security -> Code scanning, not blocking |
| Vulnerability check | `tools/ci/vulncheck.sh` (govulncheck) | every push and promotion, not the daily pipeline | no known vulnerability with a fix in code the generator calls | |
| Consumer gate | `tools/client-smoke.sh`: oapi-codegen generates a Go client from the newest release of each tested series, `go vet` compiles it with a provider-style scenario | every pipeline run, blocking | the documents work for a third-party generator |
| Contract test | `opnsense-api-spec verify` on a throwaway VM with every plugin (`tools/testvm.sh`) | every pipeline run for each release whose current state is not yet verified | the description against a real firewall |
| Contract test, parallel (local only) | `tools/parallel.sh`: the same test split over plugin groups, one fresh VM each, plus one VM per release that installs every plugin together | before a push that changes the contract test or the VM harness | the same as the contract test, in a fraction of the time ("Parallel local runs") |
| Publishing round trip | `tools/ci/roundtrip.sh` on a draft release, `tools/ci/check-published.sh` after a live run | every promotion; every live run | names, checksums and provenance as GitHub stores and serves them |

## Claims and their tests

| Claim | Tests |
|---|---|
| S1 | `TestVerifyCatalog`, `TestVerifyCatalogRefusesBadKeyMaterial`, `TestVerifyCatalogRevokedKeyOnlyForOlderSeries`, `TestEmbeddedKeysCoverPublishedSeries`, `TestRevokedKeyRefusedForNewSeries`, `TestVerifyPackage`, `TestSumHash`, `TestEncodePkgBase32`, `TestKeysHaveOneTrusted`, `TestLearnKeysOneWay`, `TestKeyChainAcrossSeries`, `TestMatrixSkipsFrozenSeries` (the key chain still runs through a frozen series, ADR 0026), `TestUnknownKeyFailsLoudly`, `TestStaleCachedPackageIsRefetched`, `TestValidRelease`, `TestDiscoverIgnoresBadNames` (a directory name from the unsigned mirror listing becomes a release only in the shape of a release of its series), `TestCoreMatchesRelease` (the signed core version must belong to that name), `TestGetRetriesServerErrors` (5xx and connection faults are retried, a refusal is not; safe because every file is checked against the signed catalog), `TestProxyRefreshesCatalog`, `TestProxyRefetchesRebuiltPackage` (a cached package an OPNsense rebuild replaced under the same name is fetched again; a mirror file that matches no catalog entry is refused), `TestReadArchiveZstd`, `TestReadArchiveXZ`, `TestParseCatalog`, `TestCacheWritesAreAtomic` (writers of the shared download cache never fail because of each other, and a reader never sees a partial file: package proxies of parallel VMs share it); image checks in `tools/testvm.sh prepare` |
| S2 | `TestGolden`, `TestGeneratorRule` (a changed derived API needs a newer `GeneratorVersion` than the golden files), `TestDeterminism`, `TestWriteSideOnRealSources`, `TestLoadAllFixture`, `TestWriteSideGaps`, `TestSetAnswer`, `TestReloadAnswer`, `TestJudge` and `TestJudgeDelete` (`answer`: how a hand-written write says that it stored, only from exact forms), `TestRows` and `TestRowsOnModel` (a field that holds objects of another list: the real os-nginx controller; ten small changes of its code, each of which must no longer count), `TestUnwritten` (the coverage report names a list no operation writes, also when its objects are not written through a field), `TestGenericListActions` and `TestListParamNotGuessed` (actions that take the list as a parameter, read once per name of the controller's closed list), `TestInstantiatedModel` (the model of a controller that does not declare one), `TestSetThatAdds` and `TestSetWithoutUUIDAdds` (a set that adds without the uuid is the list's add, in the data and the OpenAPI document), `TestSaveSets` (fields an overridden `save()` computes), `TestEmptyFilled` and `TestEmptyFills` (`empty_filled`: only the exact forms of `setValue` and of controller code that make up a value), `TestServerSetAndWriteOnly` (`server_set`, `write_only`, `empty_ignored` from the field classes' `setValue` and `__toString`), `TestListFields` (list fields, separator, order kept), `TestResolveSettings`, `TestResolveService`, `TestSnake`, `TestOverlay`, `TestOwnSettingsKeys` (the root key of an own settings get/set is read from its code, or left empty), `TestClassify`, `TestSetBaseHookIsCustomLogic`, `TestOwnActionWrapper` (never the generic key for an own action), `TestControllerSaveIsCustomSave`, `TestHooks`, `TestHookSets` (the fields a controller's `setBaseHook` assigns), `TestGetAdds` and `TestParseGetAdds` (the keys a get action writes into its `getBase` result: IPsec's `uuid`, `org_uuid`), `TestHookSetsAreComputed` (they are `computed` on its add and set endpoints), `TestLegacyItemActions` (hand-written item actions of older controllers, real sources of cron, os-freeradius and os-zerotier, are typed as the helper calls they replace, with the gap custom-logic; their adds are marked id-not-returned; model-level get and set stay as they are), `TestAddsAreNotFields` (of the keys a get action writes into its answer only those that are not fields of the entry are `adds`), `TestApplyFromServiceClass` and `TestParseServiceClass` (a model is activated by the service controller whose `$internalServiceClass` it is; further service actions named after the model or its path come in `apply_more`, a display action does not), `TestStripCommentsKeepsStrings`, `TestMatchSkipsStrings`, `TestStatementEnd`, `TestSplitArgs`, `TestQualify`, `TestClasses`, `TestMayDiffer`, `TestHasAndFirst`, `TestEveryCodeIsDocumented`, `TestFingerprintIgnoresCommentsAndWhitespace`, `TestFingerprintCoversFieldClasses` (a changed field class changes the framework hash, so one plugin version never maps to two fragments on one framework), `TestCompare`, `TestInvariants`, `TestCompareSafesearchMove`, `TestLiveSummary` (both packages, on the extracted golden release 26.7.7; fails instead of skipping with `GOLDEN_REQUIRED=1`) |
| S3 | `TestRowsSchema` (objects in requests, every member required, no default; a read allows the UUIDs of the whole model), `TestValidate`, `TestValidateDocument`, `TestClassification`, `TestRenderWrappersAndSchemas`, `TestFilledFieldNotRequired`, `TestRenderFragmentUsesCommon`, `TestRenderVerifiedSample`, `TestSchemaRejects`, `TestEveryValueListClassified` (every list of values in the schema is named open or closed in the table "Lists of values" of `docs/capabilities.md`, with exactly its values), `TestWrite`, `TestDataID` (the data state names itself; any changed bit gives another ID), `TestRoundTripAndFormat`; `tools/client-smoke.sh` |
| S4 | the contract test on the VM; its building blocks: `TestRowsCycle`, `TestRowsFaults` and `TestRowsShape` (lists of objects: written, read back in order, every claim about a member tried; a firewall that sorts them, drops a member or takes an incomplete object fails the test; leftovers are a note only where the data has `rows-left`), `TestCandidates`, `TestRequestKeysAndSearchMethod` (two keys around the object, a search by POST only), `TestUpdateTriesNextField` (a change refused for other fields is followed by one of another field), `TestSamples`, `TestApplySample` and `TestSampleSet` (declared values in `internal/verify/samples.json` for objects whose valid combination the data does not give: each with a reason, on fields the model has, used before generated ones), `TestCandidatesUseDocumentationAddressesOnly`, `TestFilterRules` (generated values pass the field's pattern, length and forbidden characters), `TestSameValue`, `TestWriteValue`, `TestCompareNode`, `TestCompareNodeTypeErrors`, `TestCompareValues` (the options of every select field against what the firewall offers, in both directions where the data claims the list is complete, and in the get of a new entry the default against what is selected; a field whose read shape is the field class's own code is not compared), `TestValueDiffNotExplainedBySubset` (a gap that lets an answer leave out sections does not explain a wrong option or default), `TestCompareNodeEmptyModel`, `TestCheckModelGetShape`, `TestItemGetAdds` and `TestWithoutAdds` (a key the data says the get action adds is no difference, any other extra key is), `TestKnownGapSubsetOnlyExplainsSections`, `TestRootKeyIsData` (no gap explains a missing root key the data names), `TestEntryGet`, `TestWriteCycleAddWithoutID`, `TestWriteCycleSetRefusedByOwnCode` (an add that answers without the uuid: the new entry is found by the search before and after), `TestWriteCycleDeleteAfterWriteBack` (a delete refused after the update step is tried again after writing the changed field back, with a note), `TestRestoreCoupledFields` (values are written back one field at a time with the current values of the others, so a set that ties fields together is restored), `TestProbeOddAnswer` (an answer that is neither saved nor standard validations is a mismatch, on a set marked custom-logic the known gap), `TestWriteCycleGeneratesValues`, `TestWriteCycleDetectsIgnoredField`, `TestWriteCycleCreatesPrerequisite`, `TestWriteCyclePrerequisiteFromTheCoreWhenItIsNotTested` (a plugin tested without the core still gets its prerequisite from a core list: the core is on every instance), `TestWriteCycleUnlocksBeforeDelete`, `TestWriteCycleListOrderAndWriteOnly` (an ordered list reads back in the order written; get shows a write-only field empty; search showing it is recorded), `TestCycleFamilies`, `TestSettingsWriteBack` (a settings `set` that answers "saved" and ignores the payload is a mismatch; a passed check records the field it changed and the value as its sample, none otherwise), `TestSettingsWriteCustomSaveIsKnownGap`, `TestSettingsWrittenOnAFreshModel` (settings are written before the entry cycles, so a model that refuses settings until something saved it is skipped as on a fresh firewall, not passed), `TestSettingsWriteBackRequiredEmpty` (a required field still empty whose own value is refused: the model needs settings first, skipped, not a mismatch), `TestProbesFromClaims` (each claim of the data gives its probes with the predicted verdict: a class's own pattern refused by a value one too long, forbidden characters, every rule of a network format; for a field whose values the firewall offers, an offered key accepted and a key not offered rejected, each probe carrying the offered keys; a mask Go cannot run and every other constraint stay listed as unprobed), `TestEveryClaimProbed` (on a whole release every rule the data publishes about a stored field, pattern, integer limits, case and offered keys, gets probes that try it, with values built from the pattern where the generated texts do not fit, and a field without a gap has no setting no probe tries: requirement Q8; ADR 0020), `TestEmptyFilledProbe` (a field the firewall fills must read back with a value), `TestCaseProbe` (a field stored in lower case gets an upper-case value, which agrees only when it reads back changed), `TestWriteProbe` (a field with `limits.write` gets a value its conversion changes, upper case with spaces around it, which agrees only when it reads back converted; ADR 0022), `TestProbeRunAgrees` (a firewall that does what the data says: every probe agrees, the original values are written back, fields are probed in rounds, not one request per probe), `TestProbeRunContradictions` (a listed option rejected, a maximum the firewall exceeds, a value read back differently: each a finding on its own field, while the other fields of the round keep their verdicts; a rejection naming only other fields is a note; `custom-save` explains a difference), `TestProbeRunNotProbed` (an object whose current values are refused is not probed, and says so), `TestProbeRunInvalidDefault` (a stored default that is no option reads as nothing selected and is not written back as empty, so the model is probed; os-tor's log levels), `TestSummarize` (the claim counts of a report), `TestProbeRunModelValidationAndOverlay` (`model-validation` explains a difference on its own fields only; fields the endpoint sets itself are not probed), `TestProbeRunContext` (a field a rule over several fields refuses is probed again with another option of a select that lets its own values decide, and the select is restored; without such a context its verdicts are `explained`, not published), `TestProbeRunContextOnTopOfAnother` (a context found for one field, extended by a boolean, lets a field decide that needs two other values: a redirect port needs protocol TCP and no "no rdr"), `TestProbeRunOpaqueRead` (a get that is the controller's own code is not compared on read-back), `TestFieldWire` (a single select that marks the empty choice and one key reads as that key: OPNsense 25.7 marks the empty choice for "0" too), `TestValidation` (ADR 0018: a described class adds its rules, a class with checks of its own or in a form nobody reviewed is the gap `validation-unknown`, a class that does not call its parent's checks voids them, a setting without setter has no effect, setting names match as PHP method names), `TestLiveChecks` (on a real release every described class has a reviewed form; a firewall rule's port and IPsec's DNS servers get the checks their PHP code has; interfaces and relation fields accept the keys the firewall offers, a complete option list and Quagga's grouped prefix lists, which offer fewer entries than they accept, do not claim it; ADR 0019; HAProxy's `ChangeCase` gives `case` and the pattern checks the stored value; ADR 0020), `TestChecksOther` (BaseModel hands the checks `__toString` up to 26.1.7 and `getValue` from 26.1.8; a class that declares that method, as `UpdateOnlyTextField` whose `__toString` is always empty, makes the checks see another value than the one written, so its rules are no claim and the field carries `validation-unknown`; ADR 0020), `TestForms` (lists the forms of every release, the review aid for new ones), `TestHostnameEachElement` (HostnameField checks every list element on its own from 26.7.11, read from its loop: `each_element`), `TestHostnameListVectors` (a host name list gets a probe that only `each_element` refuses, so the contract test tells the two forms apart), `TestWriteRule` (ADR 0022: a conversion on write is described only from reviewed forms of every class of the chain that declares `setValue`; a changed form, a class without reviewed forms or two conversions in one chain stay the gap `custom-write`; a class that stores nothing is no conversion), `TestStoredWrite` (the stored value as PHP's `trim` and `strtolower` make it, the port rule only for `any` and service names, before the case), `TestGoSearch` (a relation filter, used with `preg_match`, in Go for `MatchString`; lookaround refused), `TestGoPattern` (a PCRE pattern in Go: flags, modifiers that change the meaning refused, bytes without `u`, PCRE's `$` for `preg_match`, long bounds as a length), `TestTextAccepts` (a pattern passes only when its first match is the whole value, as OPNsense's Regex validator; forbidden characters; checked as stored, after `ChangeCase`, which changes ASCII letters only); for parallel local runs `TestMake` (every plugin in exactly one group, the core in exactly one, plugins that need each other together, deterministic, balanced by measured time or count), `TestMakeNamedGroups`, `TestDependencies` (from the signed catalog and the IR's model relations; what cannot be derived is a note), `TestWeights`, `TestReadFile` (a groups file that would test a package twice is refused) |
| S5 | `TestRowsInData` (members and the verdicts about them), `TestCompareVersions` (the table `version-order.json`, published with the data; the Go client tests the same file), `TestSplitCoversEverythingOnce`, `TestHash`, `TestComposeAndStatus`, `TestBuildVariantsAndSelect`, `TestSelectConflict`, `TestFamilies`, `TestWriteSideGapsInData`, `TestServerSetWriteOnlyInData`, `TestDropStaleCompositions` (a hotfix revision built by an older generator is left out when its release has a current state), `TestVerificationPerSeries` (a fragment tested on two series shows the worse result, a write failing on one series is not hidden by a pass on another; as good results: the newest; a carried result comes from the same series), `TestCarryVerification` (an untested fragment gets the result of an identically defined, tested fragment of the same series, marked); with a third series, a frozen series' failure still shows, and a fragment tested only there keeps its own (`TestVerificationPerSeries`), `TestFirstSeen`, `TestFetchAttribution`, `TestUnavailablePackages` |
| S6 | `TestForRelease` (SBOM valid against the official CycloneDX 1.6 schema, real hashes, deterministic), `TestForReleaseRefusesBadInput`, `TestMatrixLifecycle`, `TestDecide`, `TestVerifyPlan` (also `plan -newest`, the releases of a full local run), `TestPlan` (the workflow matrix holds only built releases with release names), `TestIndexAndPlanCommands`, `TestDataIDCommand` (a published state whose content does not give its `data_id` fails), `TestNeedsVerification` (a frozen release stays verified by the generator that built it), `TestFrozenSeries` and `TestFrozenSeriesInIndex` (all but the two newest series are frozen: in the index, out of the test plan and of the refuted forms; ADR 0026), `TestUntested`, `TestVerification`, `TestOverview` (the overview in the release notes shows the result of the release's own series and names a result of another release), `TestOverviewLevels`, `TestFormOnly`, `TestFilledBySystem`, `TestConfirmedFields`, `TestWrittenFields` (only a passed write cycle is "written", a failure anywhere shows, forms kept in memory and entries the system fills are no configuration, and only a value that was read back confirms a field), `TestOverviewCode` (text from the firewall cannot act as Markdown); `tools/ci/roundtrip.sh`, `tools/ci/check-published.sh`; `tools/ci/state_test.sh` (only HTTP 404 means "no state"; a live run refuses an unattested state; a state with fewer contract test records is not saved; the replaced state is kept); `tools/ci/catalog_test.sh` (the fixed release is published from a draft before the pointer moves; an existing one with other files fails the run; a left-over draft is deleted; an unreadable pointer writes nothing); `check-published.sh catalog` recomputes the `data_id` of what is published (seen failing on `catalog-v1-386ea34c45d263ba`); `tools/ci/publish_test.sh` (the notes of a frozen release say so and name the generator that built it; a changed test overview edits the notes only, once, and keeps their other text; a left-over asset is deleted even when `SHA256SUMS` matches; the upload refuses a plan with a release name, an asset name or a link that is not one, or a plan made for another commit; `unpack-input.sh` refuses a hand-over archive with a script, a link, `..` or a path outside the hand-over paths); the "only promoted commits publish" step of `pipeline.yml` |
| S7 | `tools/ci/alerts_test.sh` (111 cases: an open decision a repository passes (WD_DECISIONS) opens the issue at once, a data release or spec commit a consumer has not pinned for 7 days opens the issue although its pin job is green on other days, one failed day sends nothing, 7 days open one issue, a new workflow that has not run yet sends nothing, a release without current data for 7 days is named, recovery closes it, the run named as the cause is the newest after the last success that did not succeed (failed, timed out, cancelled, never started), a watched workflow of another repository is reported and never re-enabled, an unreadable one fails the check, so does an unreadable published state (never read as "nothing missing"), a watched entry has its own stale threshold, an accepted entry no newest contract test needed is named, an outdated pin is named and an unreachable pin source is unread, `dev` not promoted for 7 days is reported unless a promotion runs, ...); `tools/ci/testvm_test.sh` (an error page during an update keeps the poll going; only three lost connections in a row count as the reboot; plugins and contract tests after a separate `update` use the release it recorded, `TARGET` first, a record of another series ignored); `TestReadRetriedOnceAfterTransportFault`, `TestReadFailingTwiceIsAnError`, `TestWriteIsNotRetried`, `TestApplicationAnswerIsNotRetried` (one cut answer, reset, 502 or 503 on a read is repeated once and noted in the result; a second failure, and any write, is not hidden), `TestScaleTimeouts` (request time limits stretch with `TESTVM_SLOW`) |
| S8 | `TestMutantsAreKilled` (the most important checks of S1, S4, S5 and S8 still fail when their rule is removed), `TestNewClientRefusesOtherHosts` (only https on exactly an allowed host, parsed: userinfo, path, query or fragment cannot hide another host), `TestPackageListUsesHTTP2ChecksUseHTTP1` (checks over HTTP/1.1 so a cut answer shows; the package list over HTTP/2 so detection does not depend on it), `TestFailureRule`, `TestApplyAccepted`, `TestApplyAcceptedMatchAndUnused`, `TestAcceptedEntriesHaveMatch`, `TestLoadAcceptedNeedsMatch`, `TestSetRefutedForms` (a form the newest contract test of a series refuted goes into the index and the watchdog issue; ADR 0018), `TestProbeRunRefutesUnreviewedForm` (a contradiction on an unreviewed form refutes it instead of failing the run), `TestProbeRunNotReadBackDoesNotRefuteForm` (a value accepted as predicted but read back otherwise neither refutes nor confirms an unreviewed form; the run judges it as on a reviewed form), `TestFormEvidenceConfirmed` (a form counts as confirmed only when every claim was judged as predicted at least once), `TestUnreviewedFormLimits` (limits of an unconfirmed form are not published, nor its probes' verdicts), `TestOfferedVerdicts` (the verdicts of a field whose values the firewall offers name the offered keys, so a consumer replays them against those), `TestSetUnusedAccepted` (an entry no newest contract test needed goes into the watchdog issue, not only the log), `TestWriteCycleWithoutPrerequisiteIsSkipped`, `TestWriteCycleUpdateRejectedIsNotVerified`, `TestMerge` and `TestMergeVerifiedCommand` (the reports of a contract test split over several VMs merge into the report of one run; a package tested twice, another release, instance version, generator or data state is refused; a failed check in any part fails the merge); the failure rule `Status.Failed` used by the CLI, the run summary and the report; `tools/ci/skips.sh` in `gates.sh` (any skipped Go test fails unless it is on `tools/ci/skip-allowlist.txt`, which is empty) |

`TestEveryTestIsDocumented` fails when a Go test exists that this page
does not name, or the page names one that does not exist.

## How we know a test can fail

Every rule and check is introduced with a test that was seen failing:
the code is changed so the claim becomes false, the test must go red,
then the change is reverted. Recent examples: skipping the catalog
signature check, accepting a key that is not RSA, a gap code without
documentation, a field rule that matched a commented-out function. The
golden hashes fail on any change of the derived API of three real
releases. Commit messages record the checks ("seen failing for ...").

A one-time proof does not show that a test keeps its power after later
changes. `TestMutantsAreKilled` (`internal/mutation`) repeats the proof
on every run of the unit tests (every push, promotion and pipeline run)
for the checks whose silent loss would hurt most: catalog signature,
revoked keys, package checksums, version order, the shape check's type
errors, the known-gap narrowing (sections and root keys), the match of
accepted entries, the failure rule, the settings write (a changed
value, not the current one), the list order and the generator version
rule of the golden files. Each case replaces one exact line through go's `-overlay`
(the source is not touched), runs the guarding test and requires a
failing test, not a build error. If the code changes so the line no
longer exists, the case fails and names the line, so the table follows
the code; it does not change on a schedule. About 5 seconds; skipped
with `-short`. Its first run found a real gap: removing "mismatch" from
the failure rule broke no test (`TestFailureRule` since).

A general mutation tool (go-mutesting, gremlins) was considered and not
adopted: it mutates every statement (thousands of mutants here, hours
per run), and its survivors include many equivalent mutants that a
person would have to sort on every run. That is routine work (Q4) and a
new dependency for a weaker signal than a short table of mutants that
each name the claim they break.

## Coverage

`tools/ci/coverage.sh` reports statements covered per package (CI
summary, HTML artifact) and fails below the floor in
`tools/ci/coverage-floor.txt`. Measured with `-coverpkg=./...`. A floor
is the lowest measurement minus a margin (decision of 2026-11-24): one
point for unit profiles, which measure code and are enforced everywhere;
three points for the contract profile, which depends on what the VM does
and is reported in every run but enforced only in `promote.yml`
(`check-coverage`), never on the publishing path.

| Profile | Covered | Floor | Where enforced |
|---|---:|---:|---|
| unit (all Go tests, golden releases included) | 83.0% to 83.2% | 82% | `gates.sh` (every push, every pipeline run), artifact `coverage-unit` |
| contract (the command and `internal/verify` against a VM with every plugin; `internal/verify` alone 83.0%, 2026-11-18) | 69.7% to 70.6% (per release, 0.9.4); 68.9% on 26.7.10 with 0.10.0 | 66% | `promote.yml` only (job prepare, both legs of a release merged); reported in every run with contract tests, artifact `coverage-contract` |

The contract profile fell from 72.4% (2026-11-17) because it can only
count what a firewall makes happen: branches for faults the VM rarely
produces (the transport's retry of a cut read) and for data errors that
no longer occur (a missing root key, since 0.9.4) are covered by unit
tests and `TestMutantsAreKilled` instead.
The contract test's main loop (`internal/verify`, 66% in unit tests)
runs against the VM; together the two profiles reach 87% of the
repository. The command line (`cmd/`, 14% in unit tests, 45% with the VM
run) is glue that the pipeline runs end to end. The pipeline's shell
scripts (publishing, state, assets) have no coverage measurement; they
are checked by effect: two dry runs and a draft-release round trip
before `main` moves, and a check of what was published after each live
run. Coverage says which
code ran, not whether its result was checked; the claims and the
deliberate breaks above are what make the tests count.

## Parallel local runs

`tools/parallel.sh` ([ADR 0016](adr/0016-parallel-local-runs.md))
runs the contract test of the newest release of every tested series on several
fresh VMs at once. Each release's plugins are split into groups
(`verify/groups.json`, `opnsense-api-spec groups`): three balanced
groups by default, by the measured times of the last run; plugins that
need each other always share a VM (package dependencies from the signed
catalog; model relations and inherited controller actions from the IR;
the file's `together` list for needs only a comparison run showed). The
core is tested on exactly one VM. One more VM per release installs every
plugin together and runs no test; a plugin that does not install there
or in its group fails the run, so every run still shows that each plugin
installs on the release. The groups' reports are merged into the report
one run writes (`merge-verified`; a package in two groups is an error),
and the contract coverage floor applies to each release's merged
profile.

Measured on 2026-11-26 (24 cores, KVM): 495 s to 509 s for the three
releases with 12 VMs, against 1818 s for one VM per release in a row;
the merged results equal the serial ones on every release. CI and the
scheduled pipeline do not use the parallel runner: they test every
plugin on one VM per release, which is what the parallel run is
compared against.

## Results of the contract test

The newest result per release is published with each release
(`opnsense-<release>.verified.json`) and summarised in the capability
data. Most recent local run on fresh VMs with every plugin, generator
0.10.0 (2026-11-25): 0 failures on 25.7.11, 26.1.11 and 26.7.10;
known-gap results 19/16/16 (0.9.4 on 25.7.11, 26.1.11, 26.7.9: 21/20/21;
settings answers that leave out only nested entry lists now pass).
Settings writes that change a value and restore it: 88/91/93 `ok`, 2
`known-gap` each (the setup wizard, os-stunnel); with 0.9.4, 91/93/95
passed by writing the current value back. 36 entry lists checked the
list order on 26.7.10; search returned a write-only value for os-caddy's
basic auth and os-ddclient's accounts.

## What is not tested

- Only the newest release of each tested series (the two newest series,
  [ADR 0026](adr/0026-tested-series.md)) is contract-tested on each run;
  older releases keep their last result, or have none. Frozen series are
  neither rebuilt nor tested again.
- Entry lists for which no value can be derived that the firewall
  accepts (they need certificates, hardware or other objects first) are
  read, not written; the published result says `skipped` with the reason.
- A settings model or entry whose current values the firewall refuses
  (other fields are required first), and an entry list where no entry
  could be created, are not probed; the field-probe result says
  `skipped` with the reason, and the report counts them (`claims`).
- Constraints other than options, required, boolean, integer limits and
  a text field's mask (address family, net masks, host names, a mask Go
  cannot run, ...) are not probed yet; the report lists them by name
  with the number of fields. Rules over several fields are seen only as
  rejections naming other fields, recorded as notes.
- The list order is checked on up to three ordered list fields per entry
  list, with generated values; a list field whose values cannot be
  generated (options of the instance) is not checked.
- Options are compared on every read; defaults only in the get of a new
  entry (a settings get shows the configured values, not the defaults),
  so the defaults of settings models are not checked.
- `empty_ignored` is derived from the source only: clearing a
  write-only field cannot be observed through the API.
- Responses of custom actions (no model behind them) are checked for
  reachability, not for shape.
- Business editions (no public images).
