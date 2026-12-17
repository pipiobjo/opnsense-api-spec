# 0031: Every setting is confirmed, or the data says why not

Status: implemented (generator 0.37.0, 2026-12-17)

## Context

The result of the contract test was published per resource, and the overview
gave a share: "4672 of 4899 fields confirmed". The rest was a number, not a list.
In it were fields that cannot be written at all, fields the test VM cannot
confirm, and ordinary settings nobody had looked at: the gateway of an
interface, the protocol of a port forward, the schedule of a rule. A consumer
could not tell them apart, and neither could we.

## Decision

1. **Read-only fields are no settings** and are counted apart: what the firewall
   works out when it is read, gives itself, or always fills in the write.
2. **`verified.unconfirmed` names every setting for which no value was written
   and read back, with the reason.** Reasons the data cannot derive are in
   `internal/capability/unconfirmed.json`.
3. `opnsense-api-spec unconfirmed` fails when a setting of the current generator's
   tests has neither. It belongs to the local full run. A new release of OPNsense
   with a new field is still published: the field says "reason not known".
4. A setting whose accepted values never read back as sent fails the test, also
   under a gap such as `custom-save`: it is read only, and the data is wrong.
5. A value of a class that converts what it stores counts when it reads back as
   sent. Before, such fields were never compared.

## Consequences

- A consumer can warn for exactly the settings that were not tested.
- "Confirmed" means stored and read back. Whether a service takes the setting
  over is tested for its switch only ([ADR 0029](0029-activation-proven.md)).
