# 0019: Values the firewall offers

Status: accepted 2026-11-29, implemented (generator 0.14.0)

## Context

Requirement Q8 asks that every claim the data makes about a field is
checked against a firewall or published as a gap. Step 3 of it is about
values whose validity depends on the firewall's own configuration: an
interface, a certificate, an authentication server, an entry of another
list. Up to generator 0.13.0 the data handled them in three ways:

- relation fields (`ModelRelationField`, 162 fields in 26.7.10) carried
  `validation-unknown`, because the class checks the value with code of
  its own;
- interface, certificate and other select fields whose class fills the
  option list at run time (about 190 fields) carried nothing: no options,
  no gap. A client could not tell such a field from one that takes any
  key, and the contract test made no claim about its values;
- select fields whose class changes the read answer carried
  `custom-read-shape`.

The code is the same for all of them. `BaseListField::getValidators`
accepts a key (each element, when the field takes several) only if it is
in the field's option list, and `getNodeOptions`, the read answer, lists
exactly that option list. `ModelRelationField` fills the list from the
entries of the related lists (with the model's filters), loads it again
before the check and only orders it for reading. The other classes
(`InterfaceField`, `CertificateField`, `AuthenticationServerField`, ...)
only fill the list. What the firewall accepts is therefore what it offers
when the field is read: the select answer of a `get`, or the template of a
new entry.

## Decision

1. **`limits.offered`.** A select field whose `options` are not the
   complete list (`Node.StaticOptions`: only the core `OptionField`
   without `options-dynamic` has one) gets `offered`: the value, each
   element of a list, must be a key the firewall offers for the field.
   The rule comes from the reviewed code forms of `BaseListField` and
   `ModelRelationField` (ADR 0018). The form of `BaseListField` now
   includes its read side (`getNodeOptions`, `getNodeData`), because the
   rule depends on it.
2. **Not where a class changes what is read.** When a class below the
   described one declares `getNodeData` or `getNodeOptions`, the offered
   keys may not be what the class accepts, and `offered` is not claimed.
   Example: Quagga's `GroupedModelRelationField` offers one entry per name
   but accepts every entry. Such fields keep `custom-read-shape` and no
   claim about their values; the firewall decides alone.
3. **Relation fields are described.** `ModelRelationField` gets reviewed
   forms (six from 25.7 to 26.7.10). Its fields lose
   `validation-unknown` and gain `offered`; `relations` names the lists
   whose entries are offered.
4. **Probes.** For a field with `offered`, the contract test tries the
   first key the firewall offers (predicted accepted, unless a class's
   own checks may refuse it: `validation-unknown`) and a key it does not
   offer (predicted rejected). The settings that choose what is offered
   (`filters`, `Type`, `AllowDynamic`, `Model`, ...) are counted as
   probed through those keys. Each probe carries the keys offered when it
   ran, and the published `probes` of the field list them (`offered`), so
   a consumer can replay the verdicts against the same keys.
5. **Clients check against the offered keys.** A client reads the offered
   keys (the Go client: `OfferedOptions`, from the template of a new
   entry or the settings) and checks a value against them before writing.
   A key that exists only after another write of the same plan (an entry
   the plan creates) is not offered yet; a plan that creates and
   references must check the reference after the create.

## Consequences

- Every select field is one of three: complete `options`, `offered`, or
  `custom-read-shape` (no claim). A rejection of a value of an offered
  field means the referenced object does not exist on that firewall: a
  wrong configuration, which the client can report before the write.
- The firewall's alias fields (`NetworkAliasField`, 13 fields in 26.7.10)
  are not select fields; they take addresses or alias names with checks of
  their own and stay `validation-unknown`. Port fields name port aliases
  through `format.aliases` (ADR 0018); which aliases exist only the
  firewall knows.
- Offered keys are a property of a firewall at a moment. The published
  verdicts hold against the keys listed with them, not against another
  firewall's.

## Evidence

- Built for 26.7.10 with all plugins: 355 fields carry `offered` (162
  `ModelRelationField`, 65 `InterfaceField`, 43 `CertificateField`, 19
  IPsec log levels, 9 bridge members, 6 virtual IPs, 6 authentication
  servers, 5 authentication groups and 40 more of 27 classes);
  `validation-unknown` drops from 299 to 117 fields. 53 select fields
  have neither complete options nor `offered`, all with
  `custom-read-shape` (20 Quagga grouped prefix lists, 32
  `JsonKeyValueStoreField`, 1 gateway group member).
- Corrected in 0.33.0 (2026-12-17): `ModelRelationField` and
  `JsonKeyValueStoreField` override `getNodeData` only to arrange the options
  and return what `BaseListField` reads. Their fields (197 of 26.7.11) carried
  `custom-read-shape` without cause, so the contract test never tried them.
  They have no gap now, the key-value fields claim `offered` too, and the
  test creates two entries for a relation to name (26.7.11: 26 fields keep
  the gap).
- The forms reviewed: `BaseListField` in 25.7, 25.7.1 to 25.7.11 (the
  read moved to `getNodeOptions`), 26.1 to 26.1.5 (a message per
  element), 26.1.6 to 26.7.10 (the empty key's `selected` by `isSet`);
  `ModelRelationField` in 25.7 to 25.7.2, 25.7.3 (a model cache), 25.7.4
  to 25.7.7, 25.7.8 to 26.1.11 (`DisableCache`; `group` keeps one entry
  per group value), 26.7 to 26.7.7 (no `group`), 26.7.8 to 26.7.10. None
  changes the rule.
- Contract test with the decisions above, all plugins, the newest release
  of each series (`tools/parallel.sh`, 12 VMs, 630 s wall time,
  2026-11-29), no contradiction, no refuted form:

  | Release | Probes | `offered` agreed / explained / other fields | `not-offered` agreed |
  |---|---|---|---|
  | 25.7.11 | 15,979 | 155 / 3 / 2 | 184 |
  | 26.1.11 | 18,207 | 159 / 3 / 2 | 189 |
  | 26.7.10 | 18,993 | 162 / 6 / 2 | 198 |

  Fields with `offered` that were not probed belong to objects the
  contract test does not write. An offered key was not tried where the
  firewall offered none (no certificate, no entry in the related list).
  The six `explained` on 26.7.10 are fields with `model-validation`
  whose offered key a rule over several fields refused (a DHCP range's
  interface, a bridge's span port, an assignment's device); they are not
  published as verdicts.
- The Go client replays all 42,897 published probes of the three
  releases, those of offered fields against the keys published with them;
  all agree.
