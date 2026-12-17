# 0020: Every published rule is probed

Status: accepted 2026-11-30, implemented (generator 0.15.0)

## Context

Requirement Q8 asks that every claim the data makes about a field is
checked against a firewall or published as a gap. After
[ADR 0019](0019-offered-values.md) the contract test still listed
settings that no probe tried. On 26.7.10, 108 fields without any gap
carried such a setting:

- 89 patterns (`limits.pattern`) for which the fixed list of probe values
  had no accepted value (`^0[0-9]{3}$`, `(?i)^[a-z2-7]{16}\.onion$`) or no
  refused one (`^[^\n]*$`);
- 21 fields with `ChangeCase`, which the data did not describe at all:
  OPNsense stores their value in lower case, so a value written in upper
  case reads back changed, and a consumer that compares what it wrote
  with what it reads sees a change that is none;
- a few settings counted twice or by name only (`MaskPerItem` with the
  pattern it modifies, `AsList` and `FieldSeparator` of lists, a
  lower-case `validationmessage`).

## Decision

1. **Probe values from the pattern.** When no prepared value fits, the
   contract test builds one from the pattern's syntax (each repeat its
   least number of times or once more, an alternation's first or last
   branch, a class's first plain character) and a refused one by changing,
   adding or removing one character of the accepted one. Both are checked
   against the published limits before they are sent.
2. **`limits.case`.** `ChangeCase` (`lower`, `upper`) is published where
   BaseField's `setValue` stores the value and its code is in a reviewed
   form (three forms from 25.7 to 26.7.10, all changing ASCII letters of
   a non-empty value before the checks see it). The checks of the field
   apply to the stored value. A probe writes a value in the other case;
   it must be accepted and read back changed. Every accepted probe of
   such a field is compared with its stored form.
3. **Which value the checks see.** `BaseModel::performValidation` hands
   a field's checks `(string)$node` up to 26.1.7 and `getValue()` from
   26.1.8 (two reviewed forms). A class below BaseField that declares
   that method makes the checks see another value than the one written;
   `UpdateOnlyTextField`'s `__toString` is always empty, so up to 26.1.7
   its pattern never applies. Such a field's rules are no claim: it
   carries `validation-unknown` instead. `BaseModel.php` is a framework
   file (ADR 0018, decision 6).
4. **A gate over a whole release.** `TestEveryClaimProbed` builds the
   probes of every stored field of the golden release and fails when a
   published rule (pattern, minimum, maximum, case, offered keys) has no
   probe, or a field without any gap has a setting no probe tries.

## Consequences

- This covers rules about values. Other statements, such as "a value has no
  effect", were left out until [ADR 0030](0030-every-statement-refutable.md).
- What remains unprobed are settings of fields with a gap that says the
  firewall decides (`model-validation`, `validation-unknown`,
  `custom-write`); the contract test lists them by name.
- A consumer changes the case of a value with `limits.case` before it
  checks the value and compares a read value with the changed one (the Go
  client: `Field.Stored`, `FieldInfo.Case`).
- Fields of `UpdateOnlyTextField` (passwords, API keys) lose their
  pattern on 25.7 to 26.1.7: the firewall stores what it is sent.

## Evidence

- On 26.7.10, fields without a gap with a setting no probe tries: 108
  before, 0 after; the gate passes on 25.7.11, 26.1.11, 26.7.7 and
  26.7.10 and fails with 57 fields when values are not built from the
  pattern.
- First contract test with decisions 1 and 2 (`tools/parallel.sh`, 12
  VMs, 653 s, 2026-11-30): `mask` 925/1019/1027 probes agreed on
  25.7.11/26.1.11/26.7.10, `case` 17/19/19 agreed, one contradiction:
  the DynDNS account password on 25.7.11 accepted a value with a newline
  that its pattern `^[^\n]*$` refuses. Reproduced on a throwaway VM
  (25.7.11, os-ddclient: `setItem` saved `"\nx"`, `"a\nb"`); the cause is
  decision 3. 26.1.11 and 26.7.10 refused the same value.
- Contract test with all decisions (`tools/parallel.sh`, 12 VMs, 637 s,
  2026-11-30), no contradiction, no refuted form:

  | Release | Probes | `mask` agreed / other | `case` agreed |
  |---|---|---|---|
  | 25.7.11 | 16,114 | 924 / 0 | 17 |
  | 26.1.11 | 18,368 | 1,019 / 1 rejected for other fields | 19 |
  | 26.7.10 | 19,164 | 1,027 / 1 explained, 3 not read back, 1 rejected for other fields | 19 |

  The four on 26.7.10 are fields of the interface assignments, whose
  model stores through its own code (`custom-save`): `0x` reads back as
  `0x0`; the data marks that gap.

## Amendment 2026-12-01: objects whose stored default is no option

os-tor's general settings were never probed on any series: their log
levels store the default `notifications`, which is not among the options
(`invalid-default`), so they read as nothing selected, and writing the
current values back sent `""` for two required fields. The probes now
leave such a field out of that write. The first probes of the object
found a claim no data made: its own `setAction` stores a generated
control port password when the sent one is empty. An overridden
`setAction` that does not call the generic one is now `custom-save` on
that operation (generator 0.15.1; 14 operations on 26.7.10, among them
the firmware settings, which drop `plugins`, and Wake on LAN, which
stores nothing). Evidence: os-tor alone on throwaway VMs, 25.7.11 and
26.7.10p1, 2026-12-01: before, `field-probe` skipped on both; with the
probe change, a mismatch on both (the passwords); with both changes,
`known-gap` (`custom-save`) on both, write cycle `ok`.
