---
name: review-new-release
description: Check what a new OPNsense or plugin release left to do for a person, and do it. Use at the start of a session in this repository, when a new OPNsense release or series came out, when the release notes or the data say "reason not known", when a release is published as "not verified", when somebody asks whether a release is covered or what is open, when a setting is not confirmed, and when a test value, a reason or a special case has to be added. Not for a statement that is wrong about the firewall (fix-wrong-statement) or a red run as such.
---

# What did the new release leave to do?

The daily run does the rest by itself. [docs/operations.md](../../../docs/operations.md),
"After a new OPNsense release", is the reference: which case shows where, and
which list holds what. Keep it true: when you handle a case it does not describe,
add it there in the same change.

## 1. Look

```sh
tools/open-settings.sh                                  # settings and parts without confirmation and reason
gh issue list --label needs-you --state open            # something stopped for 7 days
gh release list --limit 10                              # pre-release "not verified"?
gh run list --workflow pipeline.yml --limit 3
```

Nobody is notified about the first one. If this step is left out, it stays open.

Report what you find before you change something: release, resource, field, and
what each means for a user. A list, never a share.

## 2. Sort each case

| It is | Then |
|---|---|
| a setting the test could confirm with a better value or an entry that exists | section 3 |
| a setting the test VM cannot confirm | a reason in `internal/capability/unconfirmed.json` |
| no setting: own code always fills it | `internal/model/elsewhere.go`, `made` |
| `call`, `settings` or `list`: something no resource describes | operations.md, "Something is not described" |
| a finding: the firewall does otherwise than the data says | skill `fix-wrong-statement` |
| a new way of saving that the data cannot express | an ADR first, then the generator |

Do not name a reason because the first value failed. "The firewall refused it"
is no reason: find out what it wanted. Most fields called not testable once needed
one fitting value, and were confirmed within minutes.

## 3. Confirm a setting

1. Read the field class and the model's and the controller's checks in
   `.cache/src/<release>/core+plugins`.
2. Try it on **one** VM with a part of the data before the full run:

   ```sh
   jq '.endpoints |= map(select(.path | test("^/api/<module>/")))' \
     dist/<r>/opnsense-<r>.ir.json > .cache/part.ir.json
   opnsense-api-spec verify -ir .cache/part.ir.json -url https://127.0.0.1:<port> \
     -keyfile <keyfile> -write -packages opnsense,<plugin> -out .cache/part.json
   ```

   Look at `probes` of the field: `agreed` without `unread`, with a value that is
   not empty, is a confirmation. `explained` and `other-fields` are none.
3. The value goes where the next field of this kind finds it too: a class value
   before a sample, a relation before a fixed id.
4. A result that changes between runs is not chance until you know why: compare
   what shared the VM in each run (`groups.json` of the run).

## 4. Finish

- `tools/parallel.sh` on all series, `opnsense-api-spec unconfirmed` and `lost`, then
  `tools/consumer-check.sh` (ADR 0033): the client manages with the data alone.
- `tools/ci/gates.sh`; commit; push to `dev`.
- Write down what a person had to know that no document said. That is part of the
  change, not a note in a chat.
