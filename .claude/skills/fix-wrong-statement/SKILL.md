---
name: fix-wrong-statement
description: Find and correct statements of the capability data that are wrong about a running OPNsense, and close the gap in the tests that let them through. Use when a value is refused, ignored, lost or overwritten although the data says otherwise; when a setting cannot be changed through a consumer but can be in the web interface; when a service does not follow an applied change; when the contract test reports "takes a value", "has an effect", "loses its value" or "does not follow"; when a field is called server_set, volatile, computed, forced, not_stored, read only or not manageable; when adding a new key to the data; and before saying that something in OPNsense "cannot be set".
---

# A statement of the data is wrong

OPNsense publishes no description of its API. The data is derived from PHP, so a
wrong statement is usually ours, and it was wrong from the start: check the
oldest supported release before you think of a change in OPNsense.

Read [docs/statements.md](../../../docs/statements.md) first. It lists every
statement, the check that tries to refute it, and what a consumer does because
of it.

## 1. Why was it not found?

Ask this before correcting anything. The answer decides what else is wrong.

| Cause | Seen as | Look for siblings |
|---|---|---|
| **The test left it out.** Code skips what the data calls read only, so the data proves itself right | `sequence` of firewall rules, outbound NAT mode, group memberships | every `continue` and filter in `internal/verify` |
| **Stored is not effective.** Read back correctly, and nothing happens | ACME renewal, HAProxy jobs: a further call makes the job | the pages' calls, section 3 |
| **The test knew, the data did not.** A sample sends a value quietly with every change | address of a virtual IP, `action` of a certificate, ZeroTier switched on before a delete | no place for it since ADR 0033; what is left: `with` and `needs` in `internal/verify/samples.json`, notes of the results |
| **Conditional code read as unconditional** | a user's password was "computed" | `if` around assignments in hooks |
| **The test value was bad.** A refusal shows that a check runs, not what a good value does | addresses of port forwards looked writable, and are not | repeat with a value the field accepts |

## 2. Prove it before changing the data

1. Start a throwaway VM (`tools/testvm.sh`, `docs/testing.md`). Never another
   firewall.
2. Read the object, write **one** field, read again, and compare the **whole**
   object, not only the field. Then change another field without it and look
   whether it stays.
3. Read the PHP: the model XML (`volatile`), the field class (`setValue`,
   `actionPostLoadingEvent`), the controller (`setBaseHook`, the set action,
   `getPost(...)['field']`), the model's `serializeToConfig`.
4. Repeat on the oldest and the newest series.

## 3. Where statements come from

- Sources: `.cache/src/<release>/core+plugins/{controllers,models}/OPNsense`.
- The web pages know what the API code does not say: which endpoint Apply calls,
  and which further call follows a save. The generator compares them with the data
  (ADR 0032); the sources have them below `views`.

## 4. Correct it at the root

| What is true | Where |
|---|---|
| the value is kept elsewhere, or used while storing | `internal/model/elsewhere.go` |
| a change must send more than the changed field | `internal/ir/requests.go` |
| something else must be true first | `internal/ir/conditions.go` |
| several fields go as one value | `internal/ir/joins.go` |
| a further call makes it effective | `internal/ir/followup.go` |
| a service is switched by an endpoint of its own | `internal/ir/service.go` |
| a rule reads the code wrongly | the rule (`internal/controller`, `internal/model`), not a list |

Prefer a rule over a list. A list is right only when nothing in the code tells
the cases apart, and only together with a check that finds a missing entry.

Then, in the same change:

1. The check that would have found it. Not for this field: for its kind.
2. A unit test that fails without the correction, and a mutant in
   `internal/mutation` that shows the check can fail.
3. `internal/capability/statements.json` for a new or changed key, with the
   check and the duty of a consumer; then
   `go test ./internal/capability -run Statement -update-statements`.
4. `docs/capabilities.md`, an ADR for a decision, `GeneratorVersion`, golden files.
5. The full contract test on all series without losses, then
   `tools/consumer-check.sh`: the client, which has only the data, has to manage with
   it (ADR 0033); and
   `opnsense-api-spec unconfirmed`: every setting is confirmed or has a reason. A
   share ("95 %") is no result; the list of what is left is.

## 5. Do not

- Do not teach the test what the data does not say: no preparation, no extra field, no
  retry with a note. If the test needs it, a consumer needs it.
- Do not skip, tolerate or explain a finding to get a green run. A gap such as
  `custom-save` explains a value that reads back differently, never a statement
  that is wrong about what a value does.
- Do not call a field "not manageable" because the model says `volatile`.
- Do not report a field as writable from a refusal, and not as read only from
  a value its own checks refuse.
- Do not fix it in a consumer. A consumer that compensates hides it from the
  others.

## 6. Tell the consumers

A corrected statement changes what a client must do. Name the key, the duty from
`statements.json` and the affected resources in the commit message, and add it to
the consumer's work list.
