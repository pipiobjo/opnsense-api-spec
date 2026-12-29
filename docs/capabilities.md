# Capability data (format 1)

Status: accepted (2026-11-15). The format is the contract between this
repository and its consumers (the Go client, the OpenTofu/Terraform
provider, and anyone else); it changes only with a new `format` number.

## What it is for

The OpenAPI documents describe one release, or one package in one state
(a fragment). A client that talks to many firewalls needs the opposite
view: for one package, every resource over all versions, and for a given
firewall, which of them apply. OpenAPI has no notion of "this field exists
from version X" (concepts, section 9), and OPNsense silently ignores keys
it does not know (concepts, section 7.1), so a client without this
knowledge sends fields that do nothing.

The capability data is that view: plain JSON with a JSON Schema, readable
without any code from this repository.

## Files

| File | Content |
|---|---|
| `catalog.json` | core versions with their framework, releases with their catalog states (compositions) and test results, list of packages, and `frozen_series`: series that are no longer rebuilt or tested (OPNsense no longer supports them; their data is that of the last build and test, [ADR 0026](adr/0026-tested-series.md)) |
| `capabilities/<package>.json` | one document per package (`opnsense` is the core) |
| `capability.schema.json` | JSON Schema (draft 2020-12) for both kinds of file |
| `version-order.json` | test table of the version order (see Compatibility rules): `ordered` ascending, `equal` pairs; every implementation of the order must pass it. Added 2026-11-18; format 1 readers ignore it |

Size over 34 releases, core and 75 packages: 3.8 MB as JSON, 0.13 MB
compressed with zstd. The core document is the largest (1.8 MB).

## Identity and releases

Every data state has an ID, `data_id` in `catalog.json`: the first 16
hex digits of a SHA-256 over all files of the state (each as name, NUL,
length, NUL, content, in name order; `catalog.json` taken with `data_id`
removed). The same data gives the same ID; any change in any file gives a
new one. The build is deterministic and checks that itself: it builds
twice and fails if the results differ.

Each state is published as its own release, and two rolling releases
point to the newest one:

| Release | Changes | Use it for |
|---|---|---|
| `catalog-v1-<data_id>` | never: created as a draft, filled, then published once; an existing one is only compared with a new build, never changed | anything that must reproduce a state: a provider that embeds the data, a bug report |
| `catalog-v1` | only its release notes: the line `data_id: <data_id>` of the newest state in format 1; no files, the tag never moves | finding the newest state, then downloading `catalog-v1-<data_id>` |
| `catalog` | its files are replaced when the data changes | older consumers; kept until they read `catalog-v1`, then frozen |

The pipeline publishes the fixed release first and moves the pointer only
when it is complete, so a consumer that follows the pointer never sees a
mixed set of files (the files of `catalog` are replaced one by one and
can). After every run, `tools/ci/check-published.sh catalog` downloads the
state the pointer names as an anonymous consumer and checks it: file list,
`SHA256SUMS`, attestation, and the `data_id` recomputed from the content
(`opnsense-api-spec data-id DIR`). "Never changed" rests on that check and
on the attestation, not on GitHub alone: while GitHub's Immutable Releases
setting is off, the owner of the repository could still replace files;
the attestation of the original files would then no longer match.

Reading the pointer, then the state (anonymous; the API allows 60 such
reads per hour and address):

```sh
id=$(curl -fsSL https://api.github.com/repos/pipiobjo/opnsense-api-spec/releases/tags/catalog-v1 \
  | jq -r .body | sed -n 's/^data_id: \([0-9a-f]\{16\}\)\r\{0,1\}$/\1/p')
gh release download "catalog-v1-$id" -R pipiobjo/opnsense-api-spec
```

A new format (a breaking change, see Compatibility rules) gets a new
pointer, `catalog-v2`, and new fixed releases `catalog-v2-<data_id>`. The
format-1 pointer and its fixed releases stay as they are: a reader of
format 1 keeps working with the last format-1 state; it does not receive
newer data until it reads format 2. No format is produced twice in
parallel.

`catalog-v1-386ea34c45d263ba` (2026-11-18) is defective: its
`catalog.json` names a `data_id` over a file the archive lacks
(`version-order.json`); its content is that of
`catalog-v1-f79a4c510ffefa42`. The build has since packed every file it
hashes, and the check above recomputes the `data_id` of what is published.

All of them are GitHub pre-releases: format 1 may still change before the
first provider release that uses it. A consumer verifies `SHA256SUMS`, then the
attestation (`gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json
-R pipiobjo/opnsense-api-spec
--signer-workflow pipiobjo/opnsense-api-spec/.github/workflows/pipeline.yml
--source-ref refs/heads/main`: only the publishing pipeline on `main`
counts, not a dry run from another branch; `SHA256SUMS.sigstore.json` is
the attestation as a release asset, on releases created from 2026-12-07 on;
without `--bundle`, `gh` looks the attestation of any of the files up at
GitHub),
and reports the `data_id` it uses; a consumer that embeds the data also
recomputes the `data_id` from the content (the rule above).

## Identifiers

- **Fragment**: 16 hex digits, the hash of a package's derived API
  (concepts, section 5.2). Equal API, equal hash, regardless of release.
- **Framework**: 16 hex digits, the hash of the core's MVC base classes,
  field classes and validators (what a field takes depends on them).
  Plugins are derived against it, so the same plugin version can have a
  different fragment on a different framework.
- **Resource**: `<module>/<controller>` for a settings model (one object,
  `get`/`set`), `<module>/<controller>#<model path>` for an entry list
  (entries keyed by UUID: `search`, `get`, `add`, `set`, `del`, `toggle`).
  Example: `quagga/ospfsettings#networks.network`. Where one model path is
  served by several families of endpoints, each family is its own
  resource, `<module>/<controller>#<model path>@<family>`, with `family`
  set (bind: `bind/domain#domains.domain@primary`, `@secondary`,
  `@forward`, each with its own `add` and `search`, sharing `get`, `set`
  and `del`). An identifier is never reused for something else.
- **Field**: dotted path below the resource (`general.enabled` in settings,
  `area` in an entry). Fields of nested entry lists belong to their own
  resource, not to the settings.

## Selecting the fragments for a firewall

A firewall reports its core version (`26.7.9_1`, including the hotfix
revision) and the versions of installed packages. A hotfix is any suffix
after the release that starts with neither a digit nor a dot: OPNsense
publishes no rule for these names and has used `_1` and, since 26.7.10,
`p1`; `26.7.10p1` belongs to the release `26.7.10`, `26.7.100` and the
beta `26.1.b` do not. Versions are ordered by `version-order.json`;
hotfixes of one release in a naming the table does not list are ordered
by the text of their suffix, which can pick another hotfix of the same
release as "nearest", never another release.

1. `catalog.json` `cores["26.7.9_1"]` gives the framework, here
   `fb3734b94bf5416f`, and the release.
2. For each installed package, its document's `select[framework][version]`
   gives the fragment. This key is unique; the build fails otherwise.
3. Everything in a document with that fragment in its `in` applies to this
   firewall; everything else does not.

A combination that was never seen (a core hotfix newer than the data, a
plugin version built after the last run) has no entry. What to do then is
the consumer's policy. The Go client's, which we recommend:

1. Another hotfix revision of the same release (`26.7.9` against data of
   `26.7.9_1`): the nearest older revision, otherwise the nearest newer
   one, with a note. Revisions of one release do not change the API in
   practice, and every write is read back. The same package version seen
   on another core of the series is used the same way.
2. A package version the data has never seen: the newest fragment of the
   package in that series is used, with a warning that the combination is
   unverified.
3. An installed version older than all data of its series: read only,
   writes are refused (the data may describe fields it lacks).
4. A series newer than the data: no fragment. Writes are refused, because
   a new series can change the framework the API is derived from.

Apart from hotfix revisions of the same release, never take data newer
than what is installed for a write, and never fall back silently: a
consumer must show the note or warning.

## Variants and `in`

Everything that can change between versions is a list of variants. Each
variant has `in`: either `"*"` (all fragments the resource exists in) or
the list of fragments it applies to. Exactly one variant applies per
fragment. From a real document (os-frr, OSPF networks, shortened):

```json
"quagga/ospfsettings#networks.network": {
  "kind": "entries",
  "in": ["70ea32d17d684e96", "...13 fragments..."],
  "api": [{
    "in": "*",
    "model": "OPNsense\\Quagga\\OSPF",
    "model_path": "networks.network",
    "wrapper": "network",
    "apply": "/api/quagga/service/reconfigure",
    "operations": {
      "add":    {"path": "/api/quagga/ospfsettings/addNetwork", "methods": ["POST"], "source": "base-call"},
      "get":    {"path": "/api/quagga/ospfsettings/getNetwork", "methods": ["GET"], "params": ["uuid?"], "source": "base-call"},
      "del":    {"path": "/api/quagga/ospfsettings/delNetwork", "methods": ["POST"], "params": ["uuid"], "source": "base-call"}
    }
  }],
  "fields": {
    "enabled": [{"in": "*", "type": "BooleanField", "base": "BooleanField", "read_shape": "string", "required": true, "default": "1"}],
    "area": [
      {"in": ["70ea32d17d684e96", "...11..."], "type": "TextField", "read_shape": "string", "required": true,
       "constraints": {"Mask": "/^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/"}},
      {"in": ["48ee87c87938d808", "b04bde19061e2dec"], "type": "ModelRelationField", "base": "BaseListField",
       "read_shape": "select", "required": true}
    ]
  }
}
```

In os-frr 2.x the OSPF `area` changed from a free-text field to a
reference to an area entry: a client that sends `"0.0.0.0"` to the new
version gets a validation error, and one that reads it gets an option map
instead of a string. The data says so per fragment.

Over 34 releases, 361 of 4,924 fields have more than one variant: changed
defaults, option lists, validation masks, and a few changes of type. Texts
for the web UI (`ValidationMessage`, `BlankDesc`) are left out on purpose:
they change wording often and are not part of the contract; the OpenAPI
documents keep them.

### Field attributes

| Key | Meaning |
|---|---|
| `type` | field class as written in the model XML (`OptionField`, `NetworkField`, a plugin's own class) |
| `base` | the core base class it resolves to; decides validation and shape |
| `read_shape` | `string`, or `select` (a read returns `{key: {value, selected}}`, a write takes the keys joined by the list separator); `rows`, a JSON list of objects in both directions; `unknown` when the class could not be resolved |
| `multiple`, `required`, `volatile` | as in the model. A `volatile` field is **read only**: the firewall works its value out when it is read (the counters of an alias, the expiry date of a certificate) and ignores one that is sent, unless `input`. It is an output for a consumer, not a setting |
| `stored_in` | the model calls the field volatile, but own code keeps the value in another place, which this names. It is written and read like any other field, and it can be the same data as a field of another resource (the `servers` of a WireGuard peer are the `peers` of the instances): manage it in one place only |
| `input` | with `volatile`: the value is not stored, but used while the entry is: the data a certificate is issued with. Send it with an add; what reads back is what the result says, or nothing |
| `list` | the value is a list of elements (see [List fields](#list-fields)): `separator` joins the elements on the wire, `ordered` says whether the firewall keeps the order written. Absent for single values |
| `rows` | with `read_shape` `rows`: the value is a JSON list of objects, see [Lists of objects](#lists-of-objects) |
| `server_set` | **read only**: the firewall fills the field itself (base `UniqueIdField`, `JsonAuditField`) or its type discards every value written (`LegacyLinkField`, whose value comes from the legacy configuration); a value sent has no effect |
| `numbered` | an entry added without this field gets a number of its own (base `AutoNumberField`: the next free one, or the highest plus a step: the order of firewall rules, WireGuard's `instance`). A number sent is checked against `limits` and stored, on an add and on a set, so a consumer offers the field and takes the firewall's number where none is given. Up to generator 0.33.0 these fields were `server_set`, which was wrong |
| `write_only` | `get` returns it empty, because the type's `__toString` returns an empty string (`UpdateOnlyTextField`, `ApiKeyField`: passwords, API keys). Not a secrecy guarantee: from OPNsense 26.1.8 on, `search` returns the stored value (a password hash, the API key blob), and a raw API call sees it. A consumer that must hide it drops it from search rows itself |
| `empty_ignored` | a write of the empty value leaves the stored value unchanged (the type's `setValue` stores only non-empty values; with PHP's `empty()`, `"0"` counts as empty too). Such a field cannot be cleared through the API; a consumer should refuse the attempt instead of reporting success |
| `empty_filled` | for the empty value the firewall stores a value of its own (the type's `setValue` or the controller makes one up: OpenVPN's `vpnid` gets the next free number, a tinc network its key pair). Such a field may be empty even when it is `required`, but it has to be in an add: OpenVPN refuses an instance without `vpnid` ("A value is required") and takes one with an empty one. So send it empty when there is no value. Reading it returns the value the firewall chose; writing the empty value again can choose another one, so a consumer sends the value it read |
| `default` | the model default; absent means empty |
| `options` | static options from the model. They are the complete list of accepted values only for the core `OptionField` without the gap `options-dynamic`; every other select field accepts what the firewall offers (`limits.offered`) |
| `relations` | the lists whose entries the field names, from the model (a relation field) or, from generator 0.44.0, from the code of a field class that builds its options itself (an interface, a gateway, a certificate, a virtual IP, an alias, a group), and from generator 0.45.0 from the backend it takes them from (the gateways of a route or a firewall rule, the devices of an interface assignment or a VLAN's parent: configd actions and the plugins' device hooks): `source` is the model class, with dots and in any case (`OPNsense.quagga.ospf` for `OPNsense\Quagga\OSPF`; PHP class names are case-insensitive), `items` the list path; or `config`, the path of a list in the configuration that no model serves (legacy schedules, revocation lists, authentication servers); a value names an entry as `prefix` + the entry's `key` + `suffix`, where `key` is a field of the entry (`name` of a gateway, `refid` of a certificate, `gid` of a group), and without `key` the entry's id: its UUID, or the name a list keeps its entries under (an interface assignment's `opt1`); a field can name entries of several lists, and some fields offer other values besides (`any` in an address field, a port number); `filters`: an entry of the list is offered only when every filter's pattern matches the value of its `field` (preg_match: any match counts), how depends on `false_passes` (from generator 0.48.0): set for a relation field of the model, where a value PHP reads as false ("", "0", a missing field) passes every filter (OPNsense skips such a filter); without it a field the entry lacks reads as "0" and is matched, as the interface fields do (an assignment without `enable` fails `/^(?!0).*$/`), `php` as the model or the class's code has it, `pattern` the same in Go regexp syntax where Go can express it, and `unless` (from generator 0.48.0) for a leading negative lookahead, which Go lacks: `^(?!A)B` matches a value that does not start with A (`unless`, `^A`) and matches `^B` (`pattern`), as `/^(?!0).*$/` of an interface field that offers enabled assignments only; a pattern with other lookaround has no `pattern`; `unreviewed`, the code form (`GatewayField 4524df0d0370ce31`) a relation was described from although nobody reviewed it, published once the contract test confirmed it; `cache` (from generator 0.47.0), the seconds after which the field offers a new entry of the list at the latest: its options come from a configd action that keeps its answer (a new gateway reaches a firewall rule's gateway after up to 20 seconds, a new device an interface assignment after up to 60), and a write naming the entry before is refused as not offered, so a consumer that creates an entry and names it in the same plan retries such a refusal until then; an entry deleted is offered as long, and a write naming it then is taken (an interface assignment on a bridge that no longer exists). Which entries a field's class offers is described from reviewed forms of its code and of the backend code it runs; a class, action or hook without a description has the gap `references-unknown` |
| `limits` | what the field's classes check in a non-empty value, where derived ([ADR 0018](adr/0018-field-checks.md)): `minimum`/`maximum` of an integer field, and from generator 0.34.0 of a `NumericField`, whose value can have decimals (compare it as a decimal number, not as an integer); `pattern`, a mask or a class's own pattern in Go (RE2) regexp syntax with its flags inline, passing when its first match is the whole value (OPNsense's Regex validator; an unanchored mask still constrains all of it), matched against the value's bytes when `bytes` (a PHP pattern without the `u` modifier counts bytes) and against each list element when `per_element`; `min_length`/`max_length`, the length the same way counted (a pattern `^X{m,n}$` with a bound over 1000, which Go's regexp does not take, is published as `^X*$` with these); `forbidden`, characters the value may not contain (TextField's `AllowSpaces`, `AllowNewlines`, `AllowSpecial` from 26.1.10); `format`, see [Formats](#formats); `offered`, the value (each element of a list) must be one of the keys the firewall offers for the field when it is read: the select answer of a `get`, or the template of a new entry ([ADR 0019](adr/0019-offered-values.md)). The firewall decides them from its configuration: interfaces, certificates, authentication servers, entries of the lists in `relations`, also filtered (a relation to aliases of one type). Set on every select field whose `options` are not the complete list, unless a class changes what is read (the gap `custom-read-shape` then says so). A consumer reads the offered keys before it checks; a key that exists only after another write in the same plan (an entry the plan creates) is not offered yet; `case`, `lower` or `upper`: the firewall stores the value in that case (`ChangeCase`; ASCII letters only, as PHP's `strtolower` and `strtoupper`) and checks the stored value, so a consumer changes the case before it checks and compares a read value with the changed one ([ADR 0020](adr/0020-every-claim-probed.md)); `write`, how the field's class converts a value written through the API before it is stored and checked, from a reviewed form of its `setValue` ([ADR 0022](adr/0022-write-conversions.md)): `trim` (spaces, tabs, line breaks, NUL and vertical tabs around the value removed, PHP `trim`), `lower-trim` (ASCII letters in lower case, then trimmed), `port` (lower case and trimmed when the result is `any` or one of `format.services`, else as written); `case` applies after it. A field whose conversion is not described has the gap `custom-write` instead; `unreviewed`, the code forms of the field's classes (`PortField 59af5176511492cc`) whose checks nobody reviewed but the contract test's probes confirmed (limits that assume an unconfirmed form are not published). The firewall checks the stored value: some classes trim it or change its case first, as the format says. A rule the data cannot express is the gap `validation-unknown`; the firewall's check is then the only one |
| `constraints` | the other model settings that reach the field's class (`Mask`, `MinimumValue`, `AddressFamily`, ...), as strings; `"(structured)"` marks nested settings that are not represented. A setting the class has no setter for has no effect in OPNsense and is left out |
| `gaps` | gap codes: where the derivation is uncertain (concepts, section 8) |

An enum value's availability follows from the variants: an option exists
in the fragments of the variants that list it.

### Lists of objects

A field with `rows` is written and read as a JSON list of objects, although
its `type` says text: the controller stores each object as an entry of
another list of the same model, `items`, and keeps only their UUIDs in the
field (os-nginx: the rules of an access list, the host names of an SNI map).

```json
"data": {"type": "TextField", "read_shape": "rows", "required": true, "rows": {
  "items": "ip_acl_item",
  "fields": {
    "network": {"type": "NetworkField", "read_shape": "string", "required": true, "limits": {"...": "..."}},
    "action": {"type": "OptionField", "read_shape": "string", "required": true, "options": ["..."]}}}}
```

- `fields` describes the members like fields, without `in`. A member is a
  plain string in both directions, also when its `type` is a select.
- Every object carries every member. The controller refuses one without it and
  applies no default, so a member has no `default` even where the model
  names one.
- The firewall keeps the order. A set without the field leaves the objects as
  they are; a set with it replaces all of them.
- An invalid member is answered with HTTP 500 and an `errorMessage` that does
  not name it, not with `validations`. The stored objects stay as they were. A
  consumer should check members itself before it writes.
- `search` and the `get` of the whole model show the UUIDs, joined by ",".
- The gap `rows-left` of a `set`: the replaced objects stay stored in `items`,
  unused and out of reach of the API. Where a member refers to an entry of
  another list (an SNI map's `upstream`), that entry can no longer be deleted
  once an object that named it was replaced (upstream error, seen on
  os-nginx with 26.7.11: the plugin deletes the old entries while the list
  still names them, OPNsense refuses that, and the plugin drops the refusal).
  The gap is derived from the controller's code; the contract test holds it
  against a count: it sets the list once with the objects it holds and counts
  the stored objects with the get of the whole model before and after. More
  objects without the gap, or none left with it, fail the test. The count is
  in the notes of the write result; where the model has no get that shows
  the objects, a note says it was not counted.

### List fields

A field with `list` holds several elements in one wire string, joined by
`list.separator`. Three kinds of field have it:

| Field | Write | Read (`get`) | `ordered` |
|---|---|---|---|
| `multiple` option or relation field (`base` `BaseListField`) | selected keys, `,` | every option as `{key: {value, selected}}`, in the option order | `false`; `true` only for a relation field with `Sorted` `Y`, which lists the selected keys first in the stored order |
| set field with `AsList` (`base` `BaseSetField`: `CSVListField`, a `NetworkField` or `HostnameField` with `<AsList>Y</AsList>`) | elements joined by `FieldSeparator` (default `,`) | `{element: {value, selected: 1}}`, one per stored element, in the stored order | `true` |
| a type whose own `getNodeData` splits the value the same way (`AliasContentField`, separator newline) | elements joined by the separator | as above; the alias `getItem` also lists other aliases with `selected: 0` | `true` |

A reader takes the keys with `selected` 1 in the order of the answer
(JSON object member order; PHP keeps it). A single select (not
`multiple`, no `list`) that marks the empty key `""` and one other key
holds the other key: OPNsense 25.7 marks the empty choice for every value
PHP's `empty()` calls empty, `"0"` included; 26.1 and later do not. When the keys are `0`, `1`, ...
PHP sends a JSON list instead of an object, and the index is the key. An
empty value reads as one key `""`, which is the empty list. Because the
keys of a JSON object are unique, a read returns each element once even if
it was written twice. An element must not contain the separator.

A set field without `AsList` (a `HostnameField` that takes one name) is a
single value and has no `list`.

### Formats

`limits.format.kind` names the form of value a field class accepts. A
check runs on each element of a `list` field (BaseSetField splits the value
by its separator) unless said otherwise. Each definition follows the PHP
code it is derived from, quirks included, so that a client that implements
it agrees with the firewall; the contract test tries every rule on the
firewall, and the Go client replays those verdicts
(`opnsense/capability/formats.go` is a reference implementation).

| Kind | Classes | The firewall accepts |
|---|---|---|
| `network` | NetworkField | the value trimmed and in lower case: `any` as the whole value when `any`; else each element an IP address (PHP `FILTER_VALIDATE_IP`: no zone index, no leading zeros in IPv4) of the `family` (`ipv4`, `ipv6`; absent: both), optionally `/` and a prefix length of digits only, at most 32 (no `:` in the address) or 128. `netmask`: `forbidden` (no `/`), `allowed`, `required` (an element without `/` is refused). `strict`: no address bits set after the prefix length |
| `hostname` | HostnameField | the value trimmed; per element: with `domain_wildcard` a leading `*.`, with `zone_root` a leading `@.` is dropped first; then accepted are `@` (`zone_root`), `*` (`host_wildcard`), an IP address (`ip`), or a name passing PHP's `FILTER_VALIDATE_DOMAIN` (with `FILTER_FLAG_HOSTNAME` unless `dns_name`: labels of letters, digits and `-`, starting and ending with a letter or digit, at most 63 characters, 253 in all, a final dot ignored) that is not an IP address and has no white space, `/` or `*`. With `each_element` (from 26.7.11) every element is checked on its own; without it (upstream quirk up to 26.7.10), once an element passed, a later one is refused only by the last rule (a name with white space, `/` or `*`, or an address where none is allowed) |
| `mac` | MacAddressField | the value trimmed; per element six pairs of hex digits joined by `:` or `-`, or three groups of four joined by `.` (PHP `FILTER_VALIDATE_MAC`; no other lengths) |
| `ip-port` | IPPortField | the value trimmed; per element: for `family` `ipv4` or absent, `address:port` with an IPv4 address, or the address alone with `port_optional`; with `hostname`, `name:port` (or the name alone with `port_optional`) with a host name as in `hostname`; for `ipv6` or absent, `[address]:port`, or the address alone with `port_optional`. A port is a number 1 to 65535 (digits, no leading zero) or a name of the firewall's services database (`/etc/services`), which the data does not list |
| `url` | UrlField | PHP `FILTER_VALIDATE_URL`: only URL characters (letters, digits and ``$-_.+!*'(),{}|\^~[]`<>#%";/?:@&=``), a scheme, a host unless the scheme is `mailto`, `news` or `file`, for `http` and `https` a host name (as `hostname`) or a bracketed IPv6 address, a port up to 65535 |
| `port` | PortField | the value (each comma-separated element when `list`) one of: a number 1 to 65535 as PHP writes it (`0443` is refused); with `any` the word `any`; one of `services`; with `ranges` a range `a-b` of two numbers 1 to 65535 (PHP `FILTER_VALIDATE_INT`: optional `+`, no leading zero) with a < b, with spaces around the numbers only when `range_spaces`; with `aliases` the name of a port alias on the firewall, which the data cannot know. A single value is stored in lower case and trimmed when that makes it `any` or a service name, so `HTTPS` is taken |

A kind a reader does not know must be left to the firewall, not refused.

### Operations and actions

`operations` holds one endpoint per operation of a resource. `wrapper`
is the key around the object in request and response bodies
(`{"network": {...}}`); `outer`, where present, is one more key around it
in the response of a get (three os-squid PAC endpoints) or in the request of
an add or set and the response of a get (os-relayd). The key is always
derived: the first argument of a generic helper (`addBase('network', ...)`),
`$internalModelName` for the generic settings `get`/`set`, and for a
settings action the controller writes itself, the key its code uses
(`$result['client'] = ...` in os-freeradius, `getPost('zerotier')` in
os-zerotier). The contract test treats it as data: an answer without it is
a `mismatch`, whatever gaps the operation has. Operations with
`key` can lack a `wrapper`, see [Entries with a fixed key](#entries-with-a-fixed-key);
for `map` and `map_field` see [Lists read as one object](#lists-read-as-one-object).
For `id_field`, `needs`, `replaces`, `takes`, `returns` and `once` see
[Adds and updates of their own form](#adds-and-updates-of-their-own-form).
`not_stored` of an `api` variant marks the form of a tool or an assistant
(diagnostics, os-iperf, the setup assistant, `auth/priv`): OPNsense keeps the model
in memory only. A `set` changes no configuration, also when it answers "saved";
it checks the values, and some start a run or create a job with them. The next
`get` does not show them. A consumer does not offer such a resource as a setting.
`staged` of an `api` variant (from generator 0.48.0) says that writes to the
entries wait for the `apply` endpoint before OPNsense uses them, except the fields
`add_stores` (stored by an add) and `set_stores` (by a set): the interface
assignments, whose own code stores the device and the description of a new
assignment and queues the rest for `interfaces/assignment/reconfigure`. Until the
apply, other resources see a new entry with only `add_stores`; a field of another
resource whose relation filters on another field of it, read as missing (the
interface fields read it as "0"), does not offer it yet: monit's interface,
filtered on `enable`, offers a new assignment only after the reconfigure, a
firewall rule's at once. A consumer that writes such an entry and, before
applying, another resource naming it has to apply in between. `unknown`: which
fields are stored at once is not reviewed for these releases (both lists empty).
The contract test checks it (`staged`): an entry added and not applied, a field
that should offer it and one that should not, both again after the apply.
Other actions of the controller can store: `auth/priv/setItem/{id}` changes the
privileges of users and groups, `core/initial_setup/configure` the configuration.

`section` of a settings `get` or `set`: the endpoint shows or takes only this
section of the model, still under the `wrapper` (os-relayd, os-stunnel, source NAT:
`general`). `forced` names
fields the endpoint sets to a fixed value whatever the request says, and
`computed` fields it fills itself; a value sent for them is overwritten.
`may_compute` names fields the endpoint fills under a condition only (it hashes a
user's password when one is sent): a value is taken, and can read back changed.
`needs` names fields **every change must send**, with the stored value when
they stay, and every add, with the default: the controller reads them from the
request and takes a missing one for empty. The value is lost (a WireGuard peer leaves
its instances), or **something else changes**, and the answer is "saved": a group of
interfaces changed without `ifname` is taken out of every firewall rule, which then
holds for all interfaces; a virtual IP changed without its `interface` is removed from
it at the next `apply`. `requires` has
what must be true first, or the firewall refuses: a field of a settings `resource` (or of
the entry itself, without one) has `value`, or is a list that has in it what the entry has
in its field `holds`. With a list of entries as `resource`, one of them has that value, and
the same in `match` (the source address of a router advertisement is a virtual IP of the
same interface). ZeroTier deletes a network only while `zerotier/settings` `enabled`
is `1`, and answers "service_not_enabled" otherwise; a Kea subnet takes an interface that
`general.interfaces` names; an assigned interface is locked when it is made, and `lock`
has to be `0` before it is deleted. `joins`
names fields that go and come as one value under a key of its own: the address of a
virtual IP is `subnet` and `subnet_bits`, and its endpoints take and show
`"network": "192.0.2.10/24"`. Join the fields in a request (with the stored value of
the one that stays: both are in `needs`), split the value that is read. `sends`
has values every change must send unless the caller means something else
(`action` `manual`, or a certificate is issued again).
Examples: the bind endpoints `addPrimaryDomain`/`addForwardDomain` force
`type`; the traffic shaper's `addPipe` forces `origin` and computes
`number`; unbound's `addForward` computes `type`. `transformed` fields
are writable but stored in another form (nginx error pages store the page
content base64-encoded), so they read back differently. `adds` of an item
get are keys the action writes into its answer itself, in addition to the
model's fields (IPsec's `getConnection` adds `uuid` and `org_uuid`); they
are read only and not stored, and the contract test does not count them
as a difference. A field the action overwrites in its answer (a copied
traffic shaper rule's `sequence`) is a field, not an add. `answer` of a
write says how the endpoint reports success when it is not
`{"result": "saved"}` (add, set) or `{"result": "deleted"}` (delete): `key` holds the verdict, `saved` means stored,
`failed` refused. With `error` there is no such value: an answer with that key, even when it
is `null`, says why nothing was stored, one with `key` and without it that it was. Without `saved`, every value other than `failed` means
stored (ZeroTier's settings answer with the output of the service they
start), except "not found". An `add` may have the path of the `set`: called
without the uuid it adds an entry (os-tinc). Without `failed`, no value says that nothing was
stored (os-relayd). Any other answer is unknown: the values may or may not be stored
([ADR 0028](adr/0028-write-answers.md)). An overlay kept in
a variable counts when every use of the variable before the call is an
assignment with a literal key (the interface controllers' `laggif`,
`bridgeif`, `gifif`, `greif`). Where the fields cannot be derived (built by
a helper method, assembled after reading the request, or an expression),
the gap `overlay-unknown` says so: today os-dnsmasq options, virtual IPs
and wireguard's `addServer`. `source` says
how it was derived (concepts, section 6), `gaps` lists what is uncertain,
for example `result-not-returned` (the endpoint returns nothing) or
`post-processed` (the response may differ from the helper's). `apply` is
the endpoint that activates saved changes; writes alone change only the
stored configuration. It is the controller's own `apply` or `reconfigure`
action, else the `reconfigure` of the service controller whose
`$internalServiceClass` is the model (Maltrail's server:
`serverservice`), else the module's `service/reconfigure`. `apply_more`
lists further actions of the module's service controller, called after
`apply` in this order: those named after the model class, after the first
segment of the model path, or (for settings of the whole model) after a
top-level section, as is or prefixed with `reconfigure`: `dnsbl` for
Unbound's blocklists and Bind's DNSBL, `reconfigureGeneral` for Unbound's
settings. The code does not say which page calls which action, so this
follows OPNsense's naming; an action that only reads the model (WireGuard's
`show`) or does something else with it (ProxySSO's `createkeytab`) is not
listed. Four more are
listed by hand, because only OPNsense's web pages show that they belong to a
change: `fetchCronIntegration` of os-acme-client and os-haproxy (it makes the
scheduled jobs the settings ask for), `ids/service/updateRules` and
`proxy/service/fetchacls` (they download what was enabled)
([ADR 0024](adr/0024-activation-endpoints.md), [ADR 0029](adr/0029-activation-proven.md)).

`apply_others` (from generator 0.49.0) lists activations of other services
that collect the resource's data through a plugin hook when they rebuild:
Unbound and dnsmasq register the host names of Kea's reservations
(`static_mapping`), the firewall adds the pass rules Kea and the DHCP relay
ask for. Kea's own `apply` does not rebuild them: without
`unbound/service/reconfigure` a new reservation's name does not resolve and a
deleted one's still does. Call each after `apply` and `apply_more`, once per
apply, when every condition in `when` holds: `field` of the settings resource
`resource` has the value `equals` (Unbound runs and has `general.regdhcpstatic`
on); without `when`, always. `because` names the hook. The producer side is
read from the plugin hooks: the function a plugin registers for a hook, the
models it instantiates and their sections it reads; a resource gets the
activation when it writes such a section. The three consumers (Unbound,
dnsmasq, the filter) are described in the generator, with what their code
must contain for the description to hold, and only producers whose effect
was measured on a test VM enter the data (26.7.11p3 and 26.1.11, 2026-12-29:
Kea's reservations, subnets and settings, the DHCP relay); the hooks of 15
further plugins with firewall rules are candidates until measured. The
contract test calls these endpoints as activations of their own resources
(`activation`); the effect itself is measured by the provider's acceptance
test on a VM, not per release by the contract test.

An activation is described under `actions`, by its path:

- It did its work when `status`, `result` or `response` is "ok" (any case, line
  breaks around it). Where it answers otherwise, `done` has the `key` and every
  value that means success; "no change" is one.
- `service` says what it starts and stops: `status` is where the state is read
  ("running", "stopped", "disabled", "unknown"); `get`, `set`, `wrapper` and
  `enabled` name the settings field that switches it. IPsec has no such field:
  POST to `switch` with `/1` or `/0` behind it, and read `switched`.
- **"failed" does not always mean that a change failed.** With the service
  switched off and not running, several answer "failed" because there is nothing
  left to stop. Read the switch and the status before reporting an error.
- **"ok" does not always mean that the service runs.** On 25.7 and 26.1
  `reconfigure` answers it also when the start failed; the status tells. Monit there
  starts at the second `apply` only.
- A service that still runs after it was switched off and activated is not stopped
  by another activation: FreeBSD's scripts refuse that while the switch is off, and
  the answer is "ok". Switch it on, activate, switch it off, activate.
- It answers only when the service has stopped and started: up to two minutes
  were measured.

`gaps` on an API variant concerns the stored data as a whole: `custom-save`
when the model saves or loads through its own code (`serializeToConfig`:
bind domains, the firewall filter, os-frr's general settings; `init`: the
setup wizard, which reads every value from the rest of the configuration,
so a value written to it does not read back) or the entries are
stored through `toLegacy`/`fromLegacy` (interface assignments, which drop
the DHCPv6 options unless the IPv6 type is DHCPv6), or the controller
overrides `save` (os-stunnel's services, which set `general.enabled` from
the enabled tunnels; the write operations carry the gap as well) or
its own `setAction` without the generic one (os-tor stores a generated
control port password for an empty one). A
field's `gaps` has
`custom-write` when its type converts or normalizes values on write. Both
are read from the PHP classes; they say that a value may be stored
differently from the request, not how. A consumer that reads back after
writing should expect differences there and report them as such.

A `del` has `in_use`: what the delete does with each field that names
the deleted entry. `in_use.fields` lists every field of the release
whose relation names entries of the deleted list (`model`, `items`: the
list of the referring entries, absent for a field of a model's settings,
`field`: its path below the entry) with its `effect`:

- `refused`: while the field names the entry, the firewall deletes
  nothing and answers HTTP 500 with an `errorMessage` naming what does.
- `deleted`: the referring entry is deleted with it (Unbound deletes a
  host's aliases, IPsec a connection's locals, remotes and children).
- `cleared`: the deleted entry is removed from the field (WireGuard
  removes a client from the servers' peers; a field whose value is kept
  in the deleted entries themselves goes with them).
- `kept`: the field keeps naming an entry that is gone. Such an entry
  reads back as if the field were empty, because a get shows only the
  values a field offers, while the configuration still holds the
  reference; a later change of the entry can be refused for it until the
  field names something that exists (measured for an OpenVPN instance,
  a gateway and an interface assignment); that includes the unlock a delete needs, so an interface assignment naming a deleted IPv6 gateway can be deleted only after that field is changed, and an entry created later
  under the same key (an interface assignment `opt1`) is named by it.

`only_value`: the effect holds while the deleted entry is the field's
only value; with others, `otherwise` does. A certificate's delete looks
for its refid as the whole text of an element, so an IPsec local naming
only that certificate refuses it, one naming two keeps the reference.
`apply`: the delete's apply endpoint does it, not the delete; until then
the reference stays. The interface assignment's `reconfigure` deletes the
firewall rules on the deleted interface alone and removes it from the
rules on several. A deleted interface assignment stays in the
configuration until that apply: other fields still offer it, and a new
assignment made before gets its name. `note`: what the delete refuses besides, not by a
field (a system user, a locked interface assignment).

Where these come from: the base class's `delBase` refuses only where the
controller switches its check on (`$internalModelUseSafeDelete = true`),
and that check looks for the uuid as text in fields directly in an entry
of a model kept under its own node; a field that names the entry by
another key (a name, a refid), lies deeper in the entry, belongs to a
model's settings or to a model kept on a legacy list (port forwards,
users, certificates, gateway groups) is not found and keeps the
reference. A delete action with code of its own checks elsewhere: the
gateway's delete looks for its name in the assignments' IPv4 gateway,
the gateway groups and static routes (not the IPv6 gateway, not a rule's
gateway), the firewall alias's for its name in the fields of rules its
code lists, a virtual IP's for its address in port forwards and legacy
outbound NAT rules. Each such action is a code unit whose forms are
reviewed for every release, as the field classes are; the description of
a reviewed form says which lists and fields each check looks at and how
it compares, and lists the code names itself (the alias's sources) are
read from the code. A delete whose code has a form nobody reviewed has
no `in_use` and the gap `in-use-unknown`. Data built by a generator
before 0.41.0 has no `in_use` at all; before 0.46.0 it had `refused`,
`kept` and `referrers` for the whole delete instead of an effect per
field; the data says which generator built it.

A consumer that replaces an entry other entries refer to creates the
new one first, moves the references, and deletes the old one; it says
before a deletion which entries it deletes or changes with it, and which
it leaves naming an entry that is gone. The contract test deletes an
entry another one names, applies the deletion where the data says the
apply does it, reads what the referring entry stores (in the
configuration, not through a get) and compares the outcome with the
field's effect: an outcome the data does not state fails the test,
unless the delete has the gap `in-use-unknown`; the checks are counted
in the report (confirmed, undeclared, explained, not tested, mismatch).

Endpoints that are not resource operations (service actions such as
`reconfigure`, custom actions, a second endpoint of the same kind) are in
`actions`, keyed by path, with variants by fragment. A settings resource
has a `get` with a derived key; where there is none, its endpoints are
actions too: an own settings action whose code does not show one key on
the model (os-relayd's `settings/get` takes a node type, os-zerotier's
`network/get` a UUID, os-squid's `template/get` answers a zip file), and
a generic `set` without a `get` beside it (os-acme-client's `accounts`,
`actions`, `certificates` and `validations` inherit it next to their own
entry `get`; the same data is the `acmeclient/settings` resource).

### Entries with a fixed key

The entries of some lists are given by the firewall: the rulesets of the
intrusion detection (`ids/settings#files.file`). They can be changed, not added
or deleted, so the resource has `get`, `set` and `search` only. Their
operations have `key`, the field that names an entry:

- The path takes the value of that field, percent-encoded, where other lists
  take a UUID. Search rows carry it, and no `uuid`.
- The object is the whole body, in requests and responses. An object under a
  key (`{"file": {...}}`) is ignored, **although the answer is "saved"**.
- Never send the key field itself: the controller stores it, which renames the
  stored entry, and the ruleset falls back to its default.
- A `get` of a key no entry has answers `[]`, a `set` answers "failed".
- A relation to such a list takes the UUID of the stored entry, not its key (a
  policy's `rulesets`), and only entries that were written once are stored: read what
  the firewall offers for the field.
- A consumer that stops managing such an entry cannot delete it; it can only
  write the values it had before, or the defaults.
- For rulesets, `apply` activates the stored choice. The rules of a newly enabled
  ruleset are downloaded by `ids/service/updateRules`, in `apply_more`. It needs
  the internet, and answers "ok" also when a download failed.

### Lists read as one object

Two lists with a fixed key are not read entry by entry. An operation with `map`
has one object for the whole list, under its own `wrapper` if it has one (that of the
`api` is around an entry), whose keys
are the values of the field in `key`. An empty object can be answered as `[]`.

With `map_field`, each key holds the value of that one field. Properties of the
IDS rulesets (`ids/settings#fileTags.tag`):

```
GET  getRulesetproperties  {"properties": {"abuse_ch.token": ""}}
POST setRulesetproperties  {"properties": {"abuse_ch.token": "..."}}
```

- The `set` has `map` too: it takes one or more keys in the body and none in
  the path. Keys not sent keep their value, an empty value clears it.
- The firewall gives the keys. Another one is ignored, **although the answer is
  "saved"**: read the list before writing.
- A refused value is named by the stored entry
  (`fileTags.tag.<uuid>.value`), not by its key.

Without `map_field`, each key holds an entry. Export presets of the OpenVPN
servers (`openvpn/export#servers.server`): `search` is `providers`, `set` is
`storePresets/{vpnid}` with one entry under its `wrapper`.

- All values are plain text, also where the field type elsewhere reads as a
  select. `adds` (`name`, `mode`) describe the server.
- The gap `empty-not-shown`: `null` is the empty value, and `"0"` for a
  yes/no field. An empty `local_port` reads as the port of the server, so what
  is stored cannot be told from the answer.
- Only enabled servers are listed. A `set` for a server that does not exist
  answers "ok" and is stored, but never shown, and nothing can delete it: check
  that the key is listed before writing.
- A field the model does not know is ignored and answers "ok".

### Adds and updates of their own form

Templates of the captive portal (`captiveportal/template#templates.template`,
up to 26.1 `captiveportal/service#templates.template`) have one action for add and
update and no `get`; read an entry from its row of the search.

```
POST saveTemplate  {"name": "guests", "content": "<ZIP in Base64>"}        add
POST saveTemplate  {"uuid": "...", "name": "guests"}                       update
```

- No `wrapper`: the object is the whole body. `id_field` is the key that holds the
  uuid of an update; the path has none.
- `needs`: fields every update must send, also when they stay. Without one the
  answer is `null` and nothing happens.
- `replaces` of the add: an entry with the same value of this field is **updated
  without a word**. Search for it first.
- The content is stored repacked (`transformed`), so it never reads back as sent.
  An update without it keeps the stored one (`empty_ignored`).
- The answer holds no uuid (`id-not-returned`): find the entry by its name.

API keys (`auth/user_api_key#apikey`, from 26.7.10) are issued by the firewall:

```
POST /api/auth/user/addApiKey/{username}   {"result": "ok", "key": "...", "secret": "...", ...}
```

- `takes`: the parameters of the path are the values of these fields. There is no
  body.
- `returns`: fields of the new entry in the answer; the search finds the entry by
  them. `once`: values only this answer holds. **The secret is stored hashed and
  cannot be read again.**
- A field that is `computed` by the add but not by the set (`descr`) is given its
  value by an update afterwards. `username` is `computed` by the set: another value
  answers "saved" and is ignored.
- The uuid is the key itself in Base64. Treat it like the key: keep it out of logs.

### Resources that share data

Several controllers can expose the same model: `firewall/filter`,
`firewall/npt` and others share the settings of the core's firewall
model. `shared_with`
lists the other resources of the package whose API names the same model
class and model path, so the same stored data. A consumer should manage
such data through one of them, usually the one that has both `get` and
`set`; two owners of one object overwrite each other. Over 34 releases,
33 resources in 12 models have `shared_with`. Entry lists inside a shared
model are not affected: they have their own model path. The families of
one model path (above) share their data by design and list each other.

## Verification

`verified` in a resource maps a fragment to the contract test that covered
it on a throwaway instance (concepts, section 8). A plugin fragment can
be part of several series (the same plugin version on two core
releases) and is then tested on each; its one result is the worst of
the series' newest results (write, then read, then probes; as good ones:
the newest), and `release` names where it came from. A write that fails
on one series therefore shows, whatever another series did. Of the tested
series only results of the newest generator that tested the fragment take
part: an older generator judged the fragment by rules that have since been
replaced, and an older release of a tested series is not tested again, so
its old result would otherwise outweigh every current one. A frozen series
(`frozen_series`) takes part whatever generator tested it: its last result
is never renewed, but the one result applies to its firewalls too. Two real results from
os-frr on 26.7.9:

```json
"quagga/ospfsettings#neighbors.neighbor": {"verified": {"8259be67f862e47b": {
  "release": "26.7.9", "composition": "26.7.9_1~74eecaac799a",
  "generator": "0.7.0", "date": "2026-11-15T12:11:58Z",
  "read": "ok", "write": "ok",
  "steps": ["add", "read-back", "set", "read-back-set", "del"],
  "sample": {"address": "192.0.2.10", "description": "contracttest1", "enabled": "1", "pollinterval": "", "priority": ""}
}}},
"quagga/ospfsettings#networks.network": {"verified": {"8259be67f862e47b": {
  "release": "26.7.9", "composition": "26.7.9_1~74eecaac799a",
  "generator": "0.7.0", "date": "2026-11-15T12:11:58Z",
  "read": "ok", "write": "skipped",
  "runtime_required": ["area", "ipaddr"],
  "findings": ["add rejected; runtime-required: area, ipaddr", "no accepted value for: area (A value is required.)"]
}}}
```

- `read`: the worst result of the read checks of `get` and `search`.
- `write`: for entry lists the write cycle: `ok` with `set` in `steps`
  means add, update and delete were each read back; without `set`, the
  update was not tested. `list-order` in `steps` means a list field
  (`list.ordered`) was written with two elements out of sorted order and
  read back in that order. Write-only fields the cycle sent are checked
  to come back empty from `get`. For settings one field is set to a value
  different from its current one, read back, set back to the original
  value and read back again (`steps`: set, read-back, restore,
  read-back-restore), so a `set` that answers "saved" but stores nothing
  is a `mismatch`. `ok` covers the fields in `sample` (entries) or the one
  changed field (settings), not every field. `skipped` means not written,
  and is not a pass; the finding says why: for settings "model not valid in its
  default state" (a plugin needs required settings first), "set does not
  save configuration" (a job or action under the name `set`, such as
  `core/firmware`), "not a configuration resource", "no plain field" or
  "no other value accepted".
- `unconfirmed`: the settings for which no value was written and read back, each with
  the reason ([ADR 0031](adr/0031-evidence-per-field.md)). A consumer should warn when
  one of them is written. Every other setting of a tested resource was confirmed;
  fields that are read only are not mentioned.
- `activation`: the worst status of the resource's `apply` and `apply_more` when
  the test called them ([ADR 0029](adr/0029-activation-proven.md)); absent when it
  did not. `activation_steps`: `answered` (it reported success), `on` and `off`
  (the service ran after it was switched on, and no longer after it was switched
  off), `effect` (the scheduled job appeared and went). With several
  activations, the steps of the weakest. It says nothing about single fields.
- `probe`: the field probes ([ADR 0017](adr/0017-field-probes.md)):
  every field of the object (a settings model, or the entry the write
  cycle created) is set, alone, to the values the data predicts accepted
  or rejected: every option, a key that is not one, two options together,
  the empty value, `0`/`1`/`2` for booleans, the integer limits and one
  beyond each, a value matching the pattern and one not (built from the
  pattern when no prepared value fits), for `limits.case` a value in the
  other case (accepted, read back changed), the forbidden
  characters, for each rule of a [format](#formats) a value it
  decides, and for a field with `limits.offered` a key the firewall
  offers and one it does not. When a rule over several fields (`model-validation`) refuses
  every value of a field, the test looks for values of other fields (one
  single select at a time, each of its options) with which the field's own
  values decide, and probes it in that context (a port of a firewall rule
  with protocol TCP). `ok`: the firewall judged every value as predicted
  and every accepted value read back as sent. `known-gap`: the differences
  are on fields with `model-validation` for which no such context was
  found, or under `custom-save`. `skipped`: not probed (the object's
  current values are refused, or no entry could be created); not a pass.
- `probes`: per field, the values the firewall `accepted` and `rejected`,
  each about the field's own value: a rejection whose messages named only
  other fields, and a verdict a rule over several fields made without a
  context, are left out. For a field with `limits.offered`, `offered`
  lists the keys the firewall offered when the probes ran; the verdicts
  hold against those. A consumer can run them all through its own value
  check and must reach the same verdict (the Go client does so in its
  tests).
- `returned_by_search`: `write_only` fields whose stored value the
  `search` answer contained in this run (entry lists; see `write_only`).
- `runtime_required`: fields the instance required although the model does
  not mark them as required; `findings` say why a test did not pass.
- `sample`: an entry the instance accepted; for settings (since generator
  0.17.0) the one field that was changed and restored, with the value it
  was changed to. Option values in it may only exist on the test
  instance. `{}` (since generator 0.40.0): the instance accepted the entry
  without any value; before, such a sample was left out and read as none.
- `same_definition_as`: this fragment was not tested itself. The resource
  has the same definition here (every `api` and `fields` variant that
  applies) as in the named fragment, which was tested in a release of the
  same series; `release`, `composition` and the results are that test's
  (its result in this series, not its result over all series).
  Without the key, the result is from this fragment itself.
- No entry for a fragment: not tested, and no tested fragment of the
  series defines the resource the same way. Only the newest release per
  series is tested on each run; older fragments keep their last result, or
  none.
- Entry lists with several families (bind domains) get one write cycle
  per family.

Consumers should show this to users ("written and read back on 26.7.9",
"same definition as tested on 26.7.9", "not tested") rather than treat
everything as equally reliable.

## What a consumer still decides

The data describes what the firewall does. Some things a client or
provider needs cannot be derived from it, and the format says nothing
rather than guess:

- **Secrets.** OPNsense models do not mark a field as secret. Only
  `write_only` fields are recognisable, and even those are returned by
  `search` on newer releases. Fields such as a `password` or
  `secret` of type `TextField` (more than 200 over all packages) look like
  any other text. A consumer has to decide which fields to treat as
  sensitive and should err towards hiding. The Go client
  [opnsense-api-go](https://github.com/pipiobjo/opnsense-api-go) has one
  tested rule for this (`FieldInfo.Secret`: every `write_only` field plus
  text fields whose name looks like a secret, checked against a reviewed
  list over the published data); the planned provider (P1) and MCP server
  (M7) use it, and other consumers may copy it.
- **Value types.** Every value is a string on the wire. `base` and
  `multiple` decide how to present it: `BooleanField` is `"0"`/`"1"`,
  `IntegerField` and `NumericField` are numbers as strings, fields with
  `list` are lists joined by `list.separator`, `server_set` fields are set by the
  firewall. `base` is the nearest class of the core, not
  the root of the hierarchy (`StrictTextField` and `TextField` are both
  bases), so a consumer keeps a small table from base to its own type. A
  change of `base` between variants is often a refactoring in OPNsense
  with no change on the wire.
- **Unknown versions.** Business editions and versions newer than the
  data have no entry; see the order above.

## Compatibility rules

- `format` changes only for changes that break readers: renamed or removed
  keys, changed meaning. Adding keys does not change it; readers must
  ignore unknown keys. Added so far: `version-order.json` (2026-11-18);
  `list`, `empty_ignored`, `same_definition_as`, `returned_by_search` and
  the steps `restore`, `read-back-restore`, `list-order` (generator
  0.10.0); `probe`, `probes`, `limits` (`minimum`, `maximum`, `pattern`)
  and the gap `model-validation` (generator 0.12.0); in `limits` `format`,
  `bytes`, `min_length`, `max_length`, `per_element`, `forbidden`,
  `unreviewed` and the gap `validation-unknown` (generator 0.13.0);
  `offered` in `limits` and in `probes` (generator 0.14.0); `case` in
  `limits` (generator 0.15.0); `write` in `limits` (generator 0.16.0);
  `filters` in `relations`, a `sample` for settings, `adds` of get
  operations (generator 0.17.0); `apply_more` (generator 0.18.0); `empty_filled` (generator 0.22.0); `answer` of set
  operations (generator 0.23.0), of add and delete (generator 0.24.0); `outer` of add and set (generator
  0.25.0); `rows`, the `read_shape` `rows`, probes of members (`field[].member`)
  and the gap `rows-left` (generator 0.26.0); `key` of operations
  (generator 0.27.0); `map` and `map_field` of operations and the gap
  `empty-not-shown` (generator 0.28.0); `not_stored` and `numbered`, which replaces a wrong `server_set` (generator 0.34.0); `done` and
  `service` of actions, `activation` and `activation_steps` (generator 0.35.0); `stored_in`,
  `input`, `may_compute`, `sends`, and `needs` of ordinary sets (generator 0.36.0); `unconfirmed`
  (generator 0.37.0); `missing` of a document (generator 0.38.0); `joins` and `requires`
  (generator 0.39.0); `cache` of relations (generator 0.47.0); `staged`, `false_passes` of relations and `unless` of
  their filters (generator 0.48.0); `apply_others` (generator 0.49.0); from
  0.13.0 on, `constraints` lists only settings that reach the field's class. With 0.10.0 settings `write` changed from writing back the
  current value to writing a different one; older results of settings
  have `steps` [set, read-back] only.
- Fragment hashes are content addresses and do not change. A new generator
  version can produce new fragments for the same package version; the
  older ones stay in the data as long as a catalog state refers to them.
- Versions (`26.7.9_1`, `2.3_10`) are ordered by their dot-separated
  parts and then the revision after `_`, each compared as a number and then
  by any letter suffix (`2.3_10` is newer than `2.3_9`, `1.2a` newer than
  `1.2`). Any reader that picks "the newest" or "the nearest older" version
  must use this order; plain string order is wrong. The generator
  (`pkgrepo.CompareVersions`) and the Go client
  (`capability.CompareVersions`) implement it and both test against
  `version-order.json`, which is published with the data.
- Resource identifiers and field paths are OPNsense's own names. When
  OPNsense renames something, the old name stays with its fragments and the
  new one appears with the new fragments.
- `statements.json` in the archive lists every key with what it states, the check
  that tries to refute it, and what a consumer has to do because of it
  ([statements.md](statements.md)). A consumer can require a test for each entry with
  `consumer`, and so learns of a new duty before it ignores one.
- Lists of values. The JSON Schema published with a data state lists the
  values that state uses: validate a state with its own schema, not with
  the schema of an older one. Some lists can grow within format 1 (open);
  a reader that meets a value it does not know treats it as the table
  says, and stays correct. A new value in a closed list is a new format.
  `TestEveryValueListClassified` fails when the schema has a list of
  values this table does not name with exactly these values.

| Key | Values | In format 1 | A reader that meets a value it does not know |
|---|---|---|---|
| `format` (catalog and documents) | `1` | closed | refuses the data: it is another format |
| resource `kind` | `settings`, `entries` | closed | (does not occur: a new kind is a new format) |
| operation names in `api[].operations` | `get`, `set`, `search`, `add`, `del`, `toggle` | open | does not use the operation |
| operation and action `source` | `base`, `base-call`, `signature-only` | open | treats it as `signature-only`, the least derived |
| field `read_shape` | `string`, `select`, `rows`, `unknown` | open | treats it as `unknown` |
| delete `in_use.fields[].effect`, `otherwise` | `refused`, `deleted`, `cleared`, `kept` | open | does not know what the delete does with those entries: treats the delete as one that may refuse, delete or change them |
| `limits.format.kind` | `network`, `hostname`, `mac`, `ip-port`, `url`, `port` | open | does not check the value itself; the firewall checks it, as for the gap `validation-unknown` |
| `limits.format.family` | `ipv4`, `ipv6` | closed | (does not occur) |
| `limits.format.netmask` | `forbidden`, `allowed`, `required` | closed | (does not occur) |
| `limits.case` | `lower`, `upper` | closed | (does not occur) |
| `limits.write` | `trim`, `lower-trim`, `port` | open | treats the field as having the gap `custom-write`: the stored value may differ from the written one in a way it cannot predict |
| verification `status` (`read`, `write`, `activation`) | `ok`, `accepted`, `skipped`, `known-gap`, `mismatch`, `error` | open | counts it as not passed: only `ok` passes |
| verification `steps` | `add`, `read-back`, `set`, `read-back-set`, `list-order`, `del`, `restore`, `read-back-restore` | open | ignores the step: a result means what its known steps say |
| verification `activation_steps` | `answered`, `on`, `off`, `effect` | open | ignores the step, as for `steps` |
| catalog `releases[].status` | `provisional`, `final` | open | treats it as `provisional`: the release's data may still change |
| gap codes in `gaps` ([concepts, section 8](concepts.md)) | not a list in the schema | open | treats the part as not fully described, as for any gap |

## Not in format 1 yet

- `moved_from`: which field a field replaced (a rename or a move within
  the model). Not generated: OPNsense states moves only in migration code,
  and matching removed and added fields by name is wrong in most measured
  cases. Consumers map moves themselves; the provider does it in its name
  table ([ADR 0014](adr/0014-attribute-identity-and-moves.md)). If it is
  ever added, it is an optional key and format 1 stays.
