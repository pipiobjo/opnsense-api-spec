# 0025: Hand-written item actions, and lists nothing writes

Status: accepted 2026-12-12, implemented (generator 0.19.0)

## Context

The generator types an operation when its action calls one of the model
helpers of `ApiMutableModelControllerBase` (`searchBase`, `getBase`,
`addBase`, `setBase`, `delBase`, `toggleBase`); anything else is a custom
action with only its signature known. Older controllers predate the
helpers and do the same with their own code: `getNodeByReference(
'users.user.' . $uuid)` and `getNodes()` for get, `->users->user->Add()`
and `setNodes($this->request->getPost('user'))` for add,
`->users->user->del($uuid)` for delete, `new UIModelGrid(...)` for search.

On 2026-12-08 the provider's generated tests gained an update step and
failed for cron jobs: their `setJob` is hand-written, so the data had no
set operation, and every change failed at apply. The cause was wider. In
26.7.10, 71 operations of 18 controllers had this shape, among them the
complete entry lists of os-freeradius (users, clients, LDAP groups,
realms, home servers, pools), os-siproxd, os-zerotier, os-udpbroadcastrelay
and os-ftp-proxy. Those lists had no resource at all.

It went unseen because the coverage report only counted custom actions
(710 in 26.7.10) and nothing related them to the model: a list with a
model but no operation that writes it looked the same as a diagnostics
page. The contract test, the client and the provider only see what the
data describes, so none of them could notice a missing list. A missing
set on a resource that has add and delete was not checked either.

## Decision

1. Hand-written item actions of these exact shapes are read as the
   helper calls they replace (`internal/controller/legacy.go`), with the
   gap `custom-logic`. The action's name prefix says which helper (as for
   helper wrappers). Only an action that answers as the helper does counts:
   "saved" (or the base class's `save()`) for add and set, "deleted" for
   delete. os-udpbroadcastrelay's and os-ftp-proxy's adds answer the
   service reload's `{"result": "OK"}`; they stay custom.
2. A hand-written add answers `{"result": "saved"}` without the new
   entry's uuid. Its operation gets the gap `id-not-returned`; the
   contract test, and a consumer, find the new entry as the one the
   list's search shows after the add and not before.
3. The contract test handles what these actions do differently: a
   delete the firewall refuses after the update step changed a field is
   tried again after writing the added entry back, with a note (cron
   refuses to delete a job whose `origin` is no longer `cron`, and its
   `setJob` then also checks command and parameters); a field probe whose
   answer is neither "saved" nor standard validations is the known gap on
   an action marked custom-logic (os-zerotier's `set` answers its messages
   under `validation`, an upstream slip), a mismatch elsewhere.
4. The coverage report of every release lists the model lists that no
   derived add, set or del writes ("Entry lists no operation writes").
   Each is a candidate for a derivation rule, or a list the system fills
   (IDS files, OpenVPN export servers). A plugin version or OPNsense
   release that brings a new one shows it there and in the release's
   coverage diff, without an alert: nothing worked before that stops
   working. A list that loses its operations is a typed-to-untyped
   regression, which the quality report already raises.

## Consequences

- 55 operations of 26.7.10 are typed (base-call 1090 -> 1145,
  signature-only 751 -> 696); 9 lists (six of os-freeradius, two of
  os-siproxd, one of os-zerotier) can become resources, and cron jobs get their set. 14 lists
  remain unwritten, named in the report: os-relayd's generic `$nodeType`
  actions, two of os-nginx, os-tinc whose set also adds, the two whose add
  answers the reload, and lists the system fills (IDS files, OpenVPN
  export servers).
- Superseded on 2026-12-15, see "Update" below: a first version of this rule also typed actions named plainly `add` or
  `del` around their helper (auth users and groups, trust certificates and
  authorities); the contract test showed they do much more than the
  helper (`missing CA key`), so they stay "helper used internally".
- The client finds the id of an add marked `id-not-returned` the same way
  (opnsense-api-go, `Add`); a client that does not cannot write such a
  list.
- Reading the report's list after each release is review work, not an
  alert; the remaining shapes are rules to add when they matter.

## Update 2026-12-15 (generator 0.21.0)

- Actions named plainly `add` and `del` around their helper are typed like
  `addHost`: auth users and groups, trust authorities and certificates,
  gateway groups (delete) and os-acme-client certificates (delete). Leaving
  them out was wrong: their `set` runs the same own code and was typed all
  along. `missing CA key` came from changing a certificate, not from adding
  one: without `"action": "manual"` a change means to issue it again.
- An add that only calls its set without a uuid (os-wireguard's clients) is
  read as the add of that list.
- A controller's `setBaseHook` runs inside `addBase` and `setBase`. Its add
  and set get the gap `custom-logic` also when the action itself is thin.
  A set such code refuses with a message is a known gap in the write cycle.
- os-tinc (its set also adds, without an own address) and the adds that
  answer the service reload stay custom (typed since
  0.24.0, below).

## Update 2026-12-15 (generator 0.24.0)

- A set that adds an entry when it is called without the uuid (os-tinc) is
  the list's add as well: the IR marks it `creates`, the capability data
  lists `add` with the same path and no parameter.
- Adds, sets and deletes that answer with the output of their service's
  reload (os-udpbroadcastrelay, os-ftp-proxy), and deletes that answer
  "saved" (os-tinc), are typed with `answer`
  ([ADR 0028](0028-write-answers.md)).
- A controller without `$internalModelClass` (os-ftp-proxy) takes the one
  model class its hand-written actions instantiate.
- Fields such an action fills when they are stored empty (os-tinc's key
  pair) are `empty_filled`, as if the field type did it.
- Unwritten lists of 26.7.11: 14 -> 10. Left are five of os-relayd (the
  list is a path parameter), two of os-nginx (written inside another
  entry), and three that were taken for filled by the system (corrected under 0.26.0).

## Update 2026-12-16 (generator 0.25.0)

- os-relayd has one get, set, del, search and toggle that take the list as
  their first parameter. The controller checks it against its own closed
  list of names, so each action is read once per name, on the path with the
  name in it (`set/host/{uuid}`); the generic paths are no longer listed. The
  name its code treats apart (`general`) is the settings. Without a check
  that throws, or with a computed name, nothing is read
  (`internal/controller/lists.go`).
- Its requests have two keys around the entry (`{"relayd": {"host": ...}}`):
  `outer` applies to add and set as well as to get.
- It keeps `"result": "failed"` after a store and adds `"status": "ok"`:
  `answer` has no `failed`.
- Unwritten lists of 26.7.11: 10 -> 5.

## Update 2026-12-16 (generator 0.26.0)

- os-nginx keeps the rules of an access list and the host names of an SNI
  map in lists of their own. Private methods of its controller turn objects
  of the request into entries of that list and back
  (`regenerate_ipacl`, `convert_ipacl_for_client`); the model only shows a text
  field with a comment that the relation field is broken. The generator reads
  both methods and gives the field the read shape `rows` with the members the
  code names, typed as the other list defines them
  (`internal/controller/rows.go`).
- The field counts only when every get, add and set of the list names the
  same members, and every statement of the loop that writes is known. Anything
  else stays text.
- Not chosen: the other list as a resource of its own. It has no endpoint.
- What the code does not show but the firewall does: a member's default is
  not applied, an invalid member is answered with HTTP 500, and a set leaves
  the replaced entries behind (gap `rows-left`). A refused set keeps
  the stored objects.
- Unwritten lists of 26.7.11: 5 -> 3. An earlier version of this record called
  them filled by the system; that was wrong, users configure all three: which
  IDS rulesets are on (`ids/settings/setRuleset/{filename}`), their
  properties (`setRulesetproperties`) and the OpenVPN export presets
  (`openvpn/export/storePresets/{vpnid}`). Their entries have a fixed key instead
  of a UUID and cannot be added or deleted. The rulesets follow in 0.27.0.

## Update 2026-12-16 (generator 0.27.0)

- IDS rulesets (`ids/settings#files.file`) are entries the firewall knows by
  file name; the configuration only holds what was set for them. The model's
  `getFileNode` finds the entry of a name or makes one. The generator reads the
  list and its key from that method, and from the controller the get, set and
  search that go through it (`internal/controller/keyed.go`). All of it must
  match, else the actions stay custom.
- Operations get `key`: the path takes that field's value. There is no
  wrapper, no `add` and no `del`.
- The contract test changes the first ruleset, reads it back and restores it,
  and checks that a name no ruleset has reads as nothing and stores nothing.
- Unwritten lists of 26.7.11: 3 -> 2 (ruleset properties, OpenVPN export
  presets).

## Update 2026-12-16 (generator 0.28.0)

- Ruleset properties and OpenVPN export presets are read as one object, key ->
  value or key -> entry: operations get `map` and `map_field`
  (`internal/controller/mapped.go`). As before, only the exact forms count.
- The export answers an empty value and `"0"` as `null`, or with the server's
  port: gap `empty-not-shown` on the read. The contract test creates a server,
  compares what can be told, and leaves the rest uncompared.
- A preset cannot be deleted, and one for an unknown server is stored unseen.
- The overview names lists of the configuration that no endpoint is known for.
  It found one on 26.1.11 (captive portal templates) and two on 25.7.11.

## Update 2026-12-16 (generator 0.29.0)

- Templates of the captive portal: one action adds and updates, the id is a key of
  the body (`internal/controller/bodyid.go`). Operations get `id_field`, `needs`
  and `replaces`, `answer` gets `error`. A service controller without a model of
  its own has the model of its service; that types the same list on 26.1 and 25.7.
- API keys (`internal/controller/issued.go`): the add is an action of the user's
  controller, the entries belong to a model that only shows them. The generator
  follows both to the field that holds the keys. Operations get `takes`, `returns`
  and `once`. The operation ids of the OpenAPI documents stay as they were.
- The contract test tries what a consumer would stumble over: adding an existing
  name, an update without the name, an unknown id, a content that is no archive,
  another user for a key. It creates a user of its own for the key.

## Evidence

- `TestLegacyItemActions` (real sources of cron, os-freeradius,
  os-zerotier and os-udpbroadcastrelay), `TestWriteCycleAddWithoutID`,
  `TestWriteCycleDeleteAfterWriteBack`, `TestProbeOddAnswer`; mutants.
- IR of 26.7.10 with 0.18.0 and 0.19.0: unwritten lists 23 -> 14.
- Contract test on throwaway VMs, 25.7.11, 26.1.11, 26.7.10 with every
  plugin (`tools/parallel.sh`), 2026-12-12: passed. On each release the
  write cycle (add without uuid, read back, set, read back, del) is ok for
  cron jobs and the six lists of os-freeradius and two of os-siproxd;
  os-zerotier's network is a known gap (its delete answers
  `service_not_enabled` while the service is off). Three earlier runs
  the same day found what the decision now handles: adds answering the
  reload, the plain add/del of auth and trust, and cron's coupled fields,
  which the field probes left behind and the delete then refused.
