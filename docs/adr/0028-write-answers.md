# 0028: How a write with its own code reports success

Status: implemented (2026-12-15)

## Context

The base class answers a write with `{"result": "saved"}`. Two settings
actions with their own code store the values and answer something else, so
the contract test could not confirm the write and a client took it for an
unknown outcome:

- `core/firmware`: `{"status": "ok"}`, or `failure` with `status_msg`;
- os-zerotier's `zerotier/settings`: `failed` when nothing was stored,
  otherwise the output of the service it starts or stops afterwards. `OK`
  was observed, but the code does not fix that value.

## Decision

- A set operation carries `answer` (`key`, `saved`, `failed`) when its code
  shows it. `saved` is absent when the code does not fix the value; then
  everything except `failed` means stored.
- It is derived from one form of code only
  (`internal/controller/answer.go`): the answer starts as the failure, has
  exactly one other assignment, in the same block as the store, and is the
  only thing returned. Any other form gets no `answer`.
- The contract test judges the answer with the same rule and then reads
  the values back, as for every other write. The answer alone confirms
  nothing.


Since generator 0.24.0 hand-written item actions carry it too
([ADR 0025](0025-hand-written-item-actions.md)): those that store the entry
and answer with the output of the service reload (no `saved`), and deletes
that answer "saved". Without `answer` an add or set answers "saved", a
delete "deleted". "not found" never means stored or deleted.
Where no value says that nothing was stored, `failed` is absent too
(os-relayd): only `saved` then means something, every other answer is
unknown unless it has validations.

## Consequences

- A consumer that ignores `answer` takes a successful write for an unknown
  outcome, not the reverse.
- A successful ZeroTier write says nothing about the service: whether it
  started must be asked separately.

## Evidence

The rule for settings matches these two actions and no other in 25.7.11, 26.1.11 and
26.7.11 (core and all plugins).
