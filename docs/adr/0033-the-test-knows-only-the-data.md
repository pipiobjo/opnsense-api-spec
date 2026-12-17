# 33. The contract test knows only what the data says

- Status: implemented
- Date: 2026-12-17
- Related: [ADR 0030](0030-every-statement-refutable.md), [ADR 0031](0031-evidence-per-field.md)

## Context

The contract test shows that the statements of the data are true. It did not show
that they are **enough**. Where something had to be done that the data does not say,
the test did it: from its list of test values, from the template a firewall shows
for a new entry, or in its own code. It passed, and a consumer, who has only the
data, failed. The full test of the Go client found on 2026-12-17:

| What | What the test did | What the data did not say |
|---|---|---|
| ZeroTier | switched the service on first | a network is deleted only while it is on |
| Virtual IPs | sent `network` | the key exists, and no other way changes the address |
| OpenVPN | sent the whole template, with an empty `vpnid` | the field has to be there |
| Interfaces | unlocked one before it deleted it, and wrote a note | a new one is locked |

The reason was written down each time: in a sample, in a note, in the list of
unconfirmed settings. Nobody is told by a place only the test reads.

## Decision

1. **A test value is a value, never a procedure.** `internal/verify/samples.json`
   says which value is tried. What comes first (`requires`), goes with every change
   (`needs`, `sends`) or takes another form (`joins`) is a statement of the data. The
   file has no key for it, an unknown key fails, and a new one needs this record
   changed (`TestSamplesAreValues`).
2. **The test prepares only what the data says** (`internal/verify/conditions.go`).
   It first tries without: the firewall has to refuse. So a condition that is missing
   makes the operation fail, and one that is not true is refuted.
3. **An entry is made from the data alone**, not from the template.
4. **"It worked after ..." is a finding**, not a note.
5. A reason in `unconfirmed.json` that a value goes by another field counts only
   when the data says so at that field (`see`).
6. **A consumer without any of this knowledge decides too**: before a push that
   changes the data, the full test of the client runs on it
   (`tools/consumer-check.sh`).

7. **What an add or set reads from the request itself is read from the code**
   (`internal/controller/reads.go`), not collected case by case, and goes with every
   change (`needs`).

## What it found

The first full run with these rules, and the search for the pattern behind its
findings, on 2026-12-17:

| What | Without it | Shown on |
|---|---|---|
| `ifname` of an interface group | a change of its description empties the interface of every firewall rule of the group; such a rule holds for all interfaces; "saved" | 26.7 |
| `interface` of a virtual IP | a change of its description and the next `apply` take the address off the interface; "saved", "ok" | 26.7 |
| `hash_algorithm` of a Caddy user | the password becomes empty: refused in an add | 26.7.11 |
| source address of a router advertisement | has to be a virtual IP of the same interface | 26.1.11, 26.7.11 |
| `name` of a category | old firewall rules, which hold the name, lose it (rules made by the API hold its id) | read in the code |
| `name` of a group of users, `network` of a route, `type` of a Dnsmasq option, command of a cron job | the system is not updated, the route is made again, values of the other type stay, refused | read in the code |

The contract test cannot see the first two by itself: it compares the object it
changed, and the damage is at another one. Point 7 is what covers them.

## Consequences

- The published samples hold what was sent, no longer the whole template.
- `runtime_required` can name more fields than before: those the template filled.
- Points 1 to 5 are enforced by tests. Point 6 is a step of the person or session
  that pushes: a pipeline run cannot do it, because a new key fails in the client
  until the client follows it, which is the purpose.
