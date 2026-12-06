# 0022: Conversions on write as data

Status: accepted 2026-12-06, implemented (generator 0.16.0)

## Context

A field class that overrides `setValue` may store another value than the
one written. Up to generator 0.15.1 every such field carried the gap
`custom-write`: "the stored value may differ". A consumer that reads a
value back after a write (the Go client, and through it the provider)
then had two choices, both wrong: report every difference on these fields,
which fails on `HOST ` stored as `host`, or accept every difference, which
hides a value the firewall dropped. The provider did the second; a review
of the provider on 2026-12-06 found that 10 of the 18 fields of a Kea
reservation were accepted that way.

Most of these fields belong to a handful of core classes whose `setValue`
is one line. Field descriptions per class in the published catalog of
2026-12-06, and the code over the sources of all 35 releases from 25.7 to
26.7.10:

| Class | Field descriptions | `setValue` for a value written through the API |
|---|---|---|
| `NetworkField` | 251 | `trim(strtolower($value))` |
| `HostnameField` (core; the count includes Dnsmasq's) | 120 | `trim($value)` |
| `PortField` | 103 | lower case and trimmed when that gives `any` or a service name; four forms, see below |
| `MacAddressField` | 11 | `trim($value)` |
| `IPPortField` | 4 | `trim($value)` |
| `PortMappedField`, `NetworkMappedField`, `PrivField`, `MemberField`, `HostnameField` (Dnsmasq) | 12 + 6 + 2 + 1 | convert only a `SimpleXMLElement` (the configuration loader), a string is passed on unchanged |

The other converting classes (`UniqueIdField`, `StoreB64Field`,
`UpdateOnlyTextField`, `ExpiresField`, `LinkAddressField` and more)
generate, encode or split values in ways that depend on more than the
value written.

## Decision

1. The generator describes a conversion only from **reviewed forms**,
   as the field checks do ([ADR 0018](0018-field-checks.md)): the hash of
   the class's `setValue` code must be in the table `writers`
   (`internal/model/model.go`), which names what the form does. Every
   class of the chain that declares `setValue` must be known; their
   conversions compose, and at most one may change the value. Anything
   else keeps the gap `custom-write`, with the class and the form in its
   message.
2. A described conversion is published as `limits.write`: `trim`,
   `lower-trim` or `port` (lower case and trimmed when the result is `any`
   or one of `limits.format.services`, else as written). The field then
   has no gap `custom-write`. `limits.case` applies after it. The list of
   values is open ([capabilities.md](../capabilities.md), compatibility
   rules): a reader that meets an unknown value treats the field as
   `custom-write`.
3. Every described conversion is a claim the contract test tries
   ([ADR 0020](0020-every-claim-probed.md)): a value the conversion changes
   (upper case for `lower-trim` and `port`, a space before and after) must
   be accepted and read back converted. Accepted probes of these fields are
   compared with the converted value, where before they were not compared.
4. `PortField` from 26.7.8 stores a value that names an existing port
   alias as written (`Util::isPortAlias`). Which aliases exist only the
   firewall knows, so the data keeps `port`; a read-back that differs for
   such a name is reported by a consumer, not explained away.

## Consequences

- The fields of these classes, 489 of the 571 field descriptions with a
  converting class in the catalog of 2026-12-06, are described exactly. A consumer compares a read value with the
  converted written one and reports any other difference.
- A new form of one of these methods in a later release falls back to
  `custom-write` for that release until someone reviews it (`TestForms`
  lists the forms per release; `TestLiveChecks` covers the golden
  release).
- The data changes for every release (generator 0.16.0); the releases are
  rebuilt and verified again by the pipeline.

## Evidence

- Forms per release: `OPNSENSE_FORMS=.cache/src go test -run TestForms -v
  ./internal/model/`, 2026-12-06, all 35 releases: every form in the
  table, none unreviewed. `PortField`: `9f904008f0bdfa13` 25.7-26.1.2
  (`["any"] + $wellknownservices`, the union drops the first name as the
  derivation of `format.services` does), `71a339c3b5003004` 26.1.3-26.7.5
  (`array_keys`), `07fe2741d54b5f6d` 26.7.6-26.7.7 (`isset`),
  `86323d2c537d4787` 26.7.8-26.7.10 (port aliases).
- Tests: `TestWriteRule`, `TestStoredWrite`, `TestWriteProbe`,
  `TestWriteSideOnRealSources`, three mutants in `internal/mutation`.
