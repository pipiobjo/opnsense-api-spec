# 0036: The effect of a delete on each referring field

Status: accepted 2026-12-25, implemented (generator 0.46.0)

## Context

Up to generator 0.45.0 `in_use` described a delete as a whole: `refused`
(the firewall refuses while anything names the entry), `kept` (references
are left) and `referrers` (lists the delete's own code deletes or
changes). Twelve deletes with own checks (gateway, alias, interface
assignment, VLAN, virtual IP and others) said neither, eighteen deletes
with their own `del` had no `in_use` at all, and the interface
assignment's apply, which removes the firewall rules on a deleted
interface, was not described.

Reading the code showed that "the whole delete" is the wrong unit. A
delete refuses for some fields and leaves others naming a gone entry:

- delBase's check (`checkAndThrowSafeDelete`) looks for the uuid as text,
  and only in fields directly in an entry of a model kept under its own
  node (`checkAndThrowValueInUse` with `only_mvc`). A field that names
  the entry by name or refid, lies deeper, belongs to a model's settings,
  or belongs to a model kept on a legacy list (`/nat/rule+`,
  `/system/user+`, `/gateways/gateway_group+`, `/cert+`: those nodes carry
  no version attribute) is not found. The data said `refused` for 49 such
  pairs of 26.7.11, and the public description claimed that the check
  searched the whole configuration.
- The gateway's delete refuses by the assignments' IPv4 gateway, the
  gateway groups and static routes; the IPv6 gateway and a firewall rule's
  gateway keep the name. The certificate's delete compares the whole
  text, so a field with several values refuses only while the certificate
  is its only one.
- The firewall category's delete checks names (`isUsed`) besides delBase,
  os-frr's deletes a whole group (`throwGroupInUse`); neither was seen.

## Decision

1. `in_use.fields` states, for every field of the release whose relation
   names the deleted list, its `effect`: `refused`, `deleted`, `cleared`
   or `kept`; with `only_value` and `otherwise` where it depends on other
   values in the field, `apply` where the delete's apply does it.
   `refused`, `kept` and `referrers` of the whole delete are gone; `note`
   names refusals not tied to a field (a system user, a locked
   interface).
2. Each delete action with code of its own (not just `return
   $this->delBase(...)`) is a code unit whose forms are reviewed for every
   release, as the field classes (ADR 0034) and backend actions (ADR
   0035): `deleteRefs` (`internal/model/deletes.go`) holds per action the
   code it relies on, the reviewed forms and a description: rules naming
   the lists (configuration paths as the code names them), the fields, the
   key compared and how (`Exact`, member, `Contains`, `MVC`). delBase's
   own code (`delBase`, `checkAndThrowSafeDelete`,
   `checkAndThrowValueInUse`) is a unit as well; a plain delete is
   described only where its form is reviewed.
3. Lists the code names itself (the alias's `getAliasSource`, the rule
   lists of `cleanRules`, of the group's and the category's
   `ruleIterator`) are read from it and do not count for the form: a list
   upstream extends needs no review.
4. A model's list is found by other code under its mount
   (`model.ConfigList`); the interface assignments (`:memory:`) under
   `interfaces`, as `NetworkInterface` keeps them.
5. A delete whose form nobody reviewed has no `in_use` and the gap
   `in-use-unknown`. The contract test compares each field's effect, runs
   the delete's apply first where the data says `apply`, and counts an
   outcome the data does not state as a finding unless that gap explains
   it.
6. `controller.RefusesInUse` (whether the action calls
   `checkAndThrowValueInUse` before delBase) is removed: the reviewed
   forms describe that and every other own check.

## Consequences

- A consumer knows per field whether a deletion is refused, takes the
  referring entry with it, changes it or leaves it naming a gone entry,
  and whether that happens at the apply. It can order replacements and
  warn about references it leaves.
- Upstream changing a delete's code makes its form unknown: the delete
  gets the gap `in-use-unknown` until the new form is reviewed
  (`TestForms` lists it). A changed rule list does not.
- The data changes for every release (generator 0.46.0).

## Evidence

- Code of all 52 delete actions with own code and of delBase, read for
  26.7.11; forms over the sources of all 36 releases from 25.7 to 26.7.11
  (`OPNSENSE_FORMS=.cache/src go test -run TestForms ./internal/model/`,
  2026-12-25): 115 forms of 54 units (53 delete actions and delBase), all reviewed. Differences that change
  the description: the authority's delete checks its refid only from
  26.7.11, the interface group's from 26.7 also the MVC rules' networks
  and NAT target; the alias's and category's lists differ by release and
  are read from the code.
- Measured on 26.7.11p3 (2026-12-25), each as the data now says:
  a category named by a port forward (by name) and by a rule (by uuid):
  both refused; a certificate as the only value of an IPsec local:
  refused, as one of two: deleted, the refid kept; an authority with
  certificates: refused; gateways named by a rule's gateway and
  reply-to: deleted, names kept; by a static route, a group's item: refused;
  a gateway group named by a rule: refused; a virtual IP named by a port
  forward: refused, by a source NAT rule: deleted, address kept; an
  interface assignment, deleted and applied: the port forward and source
  NAT rule on it alone deleted, the port forward on `lan,opt1` left on
  `lan`, a port forward's source network, a rule's source, dnsmasq's and
  Kea's interfaces keep `opt1`.
- 26.7.11: all 216 deletes with `in_use`, 403 referring fields: 188
  refused, 12 refused while the only value (else kept), 3 refused while
  the only value of a required field (else cleared), 4 deleted, 6
  cleared, 3 deleted and 2 deleted or cleared at the apply, 185 kept.
- Tests: `TestDeleteCheck`, `TestConfigList`, `TestLiveDeleteChecks`,
  `TestEffectOf`, `TestCompleteInUse`, `TestInUseApplies`; mutants in
  `internal/mutation`.
