# 0023: What a consumer needs to build objects from the data

Status: accepted 2026-12-07, implemented (generator 0.17.0)

## Context

The provider builds a lifecycle test for every resource from the data:
the contract test's sample becomes a configuration, with an entry of each
resource a relation field points to (provider ADR 0002, generated tests).
On 2026-12-07 seven resources could not be offered that way, and settings
could only be adopted, not written. Three causes were gaps in the data:

1. A settings write test changed one field and restored it, but the data
   did not say which field or value, so a consumer had nothing tested to
   write.
2. A relation's filters were not published. os-ndproxy's alias field takes
   only aliases of type External (`<filters><type>/^[Ee]xternal.*/`); a
   consumer that creates the related alias from its own sample (type
   `asn`) is refused. 28 model files of 26.7.10 filter relations.
3. IPsec's `getConnection` writes `uuid` and `org_uuid` into its answer
   itself. The contract test counted them as keys not in the model, so the
   read check of the resource was `known-gap`, never `ok`, and the resource
   with the four that refer to it stayed below write-verified.

## Decision

1. A passed settings write test records the changed field and the value
   it was changed to as the result's `sample`.
2. `relations` carry `filters`: the related entry's field, the pattern as
   the model writes it (`php`), and the same in Go regexp syntax for
   `MatchString` (`pattern`) where Go can express it; a pattern with
   lookaround has only `php`.
3. The generator derives the keys a get action writes below the wrapper of
   its `getBase` result (`$result['connection']['uuid'] = ...`) as `adds`
   of the item get operation. The contract test does not count a described
   key as a difference; any other extra key still is one.

All three add keys to format 1 (`docs/capabilities.md`, compatibility
rules); readers ignore what they do not know.

## Consequences

- A consumer can write a settings change the contract test made, create a
  related entry that the relation's filters accept, and knows which keys
  of a get answer are not fields.
- The read check of IPsec connections can pass; whether it does is the
  contract test's verdict, not an assumption.
- Not covered: a get action that returns a literal array with extra keys
  (Kea DHCP and dnsmasq on 25.7, `this_hostname`, `this_domain`). Those
  resources pass on 26.1 and 26.7.

## Evidence

`TestSettingsWriteBack`, `TestLoadAllFixture` (filters parsed),
`TestGoSearch`, `TestGetAdds`, `TestParseGetAdds`, `TestItemGetAdds`,
`TestWithoutAdds`; four mutants in `internal/mutation`.

Contract test with every plugin on 25.7.11, 26.1.11 and 26.7.10
(2026-12-07, `tools/parallel.sh`, 12 VMs, 729 s), compared check by check
with the same run on generator 0.16.0:

| Release | ok | known-gap | skipped | accepted | Settings writes passed, with sample |
|---|---:|---:|---:|---:|---:|
| 25.7.11 | 2400 (+2) | 36 (-2) | 193 | 2 | 88 of 88 |
| 26.1.11 | 2452 (+2) | 33 (-2) | 200 | 1 | 91 of 91 |
| 26.7.10 | 2513 (+2) | 35 (-2) | 214 | 1 | 93 of 93 |

On every release the shape check of `ipsec/connections/getConnection` and
of `auth/user/get` (which adds keys the same way) moved from `known-gap` to
`ok`; no check got worse.

A settings sample must be repeatable on a fresh firewall. The provider's
generated test of `tor/general` (writing `enabled`) was refused on fresh
VMs of all three series, although the contract test had passed it: os-tor
stores log level defaults that are no option, and a model nothing has
saved yet counts them as changed, so every settings write fails until
they are set; the contract test wrote the settings after the entry
cycles, whose adds had saved the model. The settings writes now run
before the entry cycles (`TestSettingsWrittenOnAFreshModel`). Rerun with
every plugin on the same three releases (12 VMs, 680 s): only
`tor/general` changed (write cycle and field probe `skipped`, "model not
valid in its default state"); 87/90/92 settings writes passed, each with
its sample.
