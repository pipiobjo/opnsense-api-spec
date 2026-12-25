# 0034: Relations from the code of field classes

Status: accepted 2026-12-25, implemented (generator 0.44.0)

## Context

A field that names entries of another list is a relation. Up to generator
0.43.0 the data knew a relation only where the model XML names the list,
in a `ModelRelationField` (185 fields in 26.7.11), and then always by the
entry's UUID. Many more fields name entries through a field class that
builds its options at run time from the configuration or another model:
the interface of a DHCP relay names an interface assignment by its name
(`opt1`), the gateway of an interface assignment names a gateway by its
name, a certificate field names a certificate by its `refid`, a CARP
dependency names a virtual IP by its UUID or, with another setting, by its
address. The data had none of these; which list such a field names was
known only to the contract test, in a table of its own code
(`classSources` in `internal/verify/relations.go`), for five classes.

A consumer needs these relations to order its writes and to know what a
delete leaves behind: deleting an interface assignment leaves every
service that names it pointing at nothing, and a later change of that
service is refused (measured on 26.7.11 on 2026-12-25). Which outcome a
delete has per referring field ([ADR 0031](0031-evidence-per-field.md),
`in_use`) can only be stated for references the data knows.

These classes key their options in a few ways, but the details depend on
settings (`Type` of a certificate field selects certificates, authorities
or revocation lists; `Key` of a virtual IP field selects UUID or address;
`Protocol` of a gateway field filters by IP protocol) and on code that
differs between classes (an interface field leaves out groups, another
one virtual interfaces, a third one dynamic ones unless allowed). A
general reader of the PHP code would need to interpret the setters, and a
misreading would go unnoticed.

## Decision

1. Which entries a class offers is described per class from **reviewed
   forms** of its code, as the field checks ([ADR 0018](0018-field-checks.md))
   and the write conversions ([ADR 0022](0022-write-conversions.md)) are:
   the table `referents` (`internal/model/referents.go`) holds, for every
   class below `BaseListField` that sets its options at run time, the hash
   of the code that builds them (the loading method and the setters it
   reads) and a description of the lists, the key, prefix, suffix and
   filters for the field's settings. A reviewed form whose meaning
   differs has its own description.
2. A relation names a list of a model (`source`, `items`) or a list of the
   configuration no model serves (`config`), and how a value names an
   entry: `prefix` + the entry's `key` + `suffix`, the entry's id where
   there is no `key`. The model's `<filters>` setting, which these classes
   apply, becomes the relation's filters.
3. A class whose options name no entries (countries, protocols, ciphers,
   privileges) is described as naming nothing. A class without a
   description or a setting the description cannot place leave the
   field the gap `references-unknown`, next to the relations the
   description does place. Options from the backend (`configd`) are
   described by [ADR 0035](0035-relations-from-the-backend.md).
4. A form nobody reviewed keeps the description, marked with the form
   (`relations[].unreviewed`). The contract test confirms or refutes it:
   every entry of the list that the filters let through must be offered
   as its key (`ClaimRelation`); the evidence goes the way of the field
   checks' (ADR 0018), and the capability document publishes such a
   relation only once confirmed. A human reviews only a refuted form.
5. The contract test reads relations from the data only; its own table is
   gone. What it needs to create a usable entry (a gateway on the VM's
   first added interface) stays in the test as creation values, not as
   relations.

## Consequences

- 170 fields of 26.7.11 gain relations from their class; by list: 91
  interface assignments by name and 13 by name + `ip`, 39 certificates
  and authorities, 21 aliases by name, 16 lists of the configuration, 11
  groups and users, 6 virtual IPs, 2 gateways and 4 more; 40 fields carry `references-unknown`, 33 of them
  `JsonKeyValueStoreField`s whose options come from `configd` (among them
  the gateway of a firewall rule), and the device of an interface
  assignment. ADR 0035 reads those (generator 0.45.0).
- The contract test now also creates entries for and deletes entries
  named by these fields (`in_use`).
- A consumer must read `key`, `prefix`, `suffix` and `config` before it
  treats a value as an entry's UUID.
- The data changes for every release (generator 0.44.0).

## Evidence

- Forms over the sources of all 36 releases from 25.7 to 26.7.11
  (`OPNSENSE_FORMS=.cache/src go test -run TestForms -v ./internal/model/`,
  2026-12-25): 59 forms of 36 classes, all reviewed. All differences
  between the forms of a class are caching or spelling, except
  `BridgeMemberField` up to 26.7.9, which calls `str_starts_with` with
  its arguments swapped and so offers GRE and loopback devices; it has its
  own description.
- Measured on 26.7.11p3 (2026-12-25): an applied interface assignment
  named the IPv4 gateway (refused delete) and the IPv6 gateway (deleted,
  `<gatewayv6>` kept, the assignment can then not be saved); deleting
  the assignment left the gateway's `interface` naming it, and its apply
  removed or changed the firewall rules on it.
- Tests: `TestRelationsFromClass`, `TestLiveRelations`,
  `TestRelationEvidence`, `TestRelationEvidenceInResult`,
  `TestRelatedCertificates`, `TestUnreviewedFormRelations`; 19 mutants in
  `internal/mutation`.
