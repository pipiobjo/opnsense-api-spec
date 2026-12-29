# What the data states, what checks it, what a consumer does

Made from `internal/capability/statements.json`; change that file, then run
`go test ./internal/capability -run Statements -update-statements`.

A statement that nothing tries to refute can be wrong for months: up to
generator 0.35.0 the test left out every field the data called read only, and
some of them were not. So every key has a check of the contract test, or the
reason why it has none.

| Key | States | Refuted by | A consumer |
|---|---|---|---|
| `api.wrapper` | key around the object in requests and answers | `shape` | wrap the object in it; absent: the object is the whole body |
| `api.apply` | endpoint that makes stored changes effective | `activation` | call it after changes, and say when it fails |
| `api.apply_more` | further activations, after apply | `activation` | call all of them, in this order |
| `api.apply_others` | activations of other services that collect the resource's data through a plugin hook, each when its conditions hold | `activation` | after apply and apply_more call each whose when holds (read the settings resource it names), once per apply, and say when one fails |
| `api.not_stored` | the form of a tool; a set changes no configuration | `not-stored` | do not offer it as a setting |
| `api.staged` | writes to the entries wait for the apply endpoint, except the fields add_stores and set_stores; other resources see a new entry with only add_stores until then | `staged` | apply before writing another resource that names a new entry, or say why the firewall does not offer it yet |
| `api.model` | model class behind the resource | nothing: names the source; used to lock and to relate, not a behaviour |  |
| `api.model_path` | list path in the model | nothing: names the source, not a behaviour |  |
| `api.operations` | the operations there are (toggle switches the field enabled) | `toggle` | refuse an operation that is missing |
| `api.gaps` | where the store goes through own code | nothing: a gap is the statement that something is not known | read back and report a difference with the gap as its cause |
| `operation.path` | path of the endpoint | `write-cycle` | accept only paths of the resource's own module and controller |
| `operation.methods` | HTTP methods it takes | `reachable` | use one of them |
| `operation.params` | parameters of the path; a trailing ? is optional | `shape` | a get without its optional id answers with the template of a new entry |
| `operation.wrapper` | as api.wrapper, for this operation | `shape` | prefer it over the one of the api |
| `operation.outer` | one more key around the wrapper | `shape` | add it in requests of add and set, expect it in the answer of get |
| `operation.section` | the endpoint shows or takes one section only | `shape` | send and compare this section only |
| `operation.forced` | fields the endpoint sets to a fixed value | `inert` | refuse a value for them |
| `operation.computed` | read only in this operation: the endpoint always fills them itself | `inert` | refuse a value for them; offer what is read as an output |
| `operation.may_compute` | fields the endpoint fills under a condition only | `plain` | offer them, and accept another value than the one sent |
| `operation.requires` | what must be true before the operation is called | `write-cycle` | check it first and name it when it is not true; change no settings on its own |
| `operation.joins` | several fields go and come as one value under a key of its own | `write-cycle` | join them in a request, split the value that is read |
| `operation.needs` | fields the code reads from the request: every change must send them | `omit` | send the stored value with every change that does not set them, in an add the default |
| `operation.sends` | values every change must send unless the caller has others | `write-cycle` | add them to every change |
| `operation.transformed` | fields stored in another form than sent | `write-cycle` | do not compare them on read-back |
| `operation.adds` | keys of an answer that are no fields | `shape` | leave them out of the object |
| `operation.answer` | how the endpoint says that it stored | `write-cycle` | judge the answer by it, else by saved and deleted |
| `operation.in_use` | what a delete does with each field that names the deleted entry: refused, deleted, cleared or kept, while it is the field's only value or always, by the delete or by its apply | `write-cycle` | say before a deletion which entries it deletes or changes with it and which keep naming an entry that is gone; on a refusal show the firewall's message, which names the referring entries; replace a referred-to entry by creating the new one first |
| `operation.key` | entries are named by this field, not by a UUID | `write-cycle` | put its value into the path, percent-encoded; never send the field; no add, no delete |
| `operation.map` | one object for the whole list | `write-cycle` | read the list first: an unknown key answers saved and is lost |
| `operation.map_field` | each key of the map holds this field's value | `write-cycle` | send the values by key |
| `operation.id_field` | key of the body that holds the id of an update | `write-cycle` | put the id into the body, not into the path |
| `operation.replaces` | an add with the same value of this field updates that entry | `write-cycle` | search first and refuse |
| `operation.takes` | the path takes these fields, there is no body | `write-cycle` | build the path from them |
| `operation.returns` | fields of the new entry in the answer | `write-cycle` | find the entry by them |
| `operation.once` | values only this answer holds | `write-cycle` | hand them to the caller, never log them |
| `operation.source` | how the operation was derived | nothing: tells the origin, not a behaviour |  |
| `operation.gaps` | where its answer or effect is uncertain | nothing: a gap is the statement that something is not known | handle the codes it knows, treat the others as not fully described |
| `action.kind` | what sort of endpoint it is | nothing: a name, not a behaviour |  |
| `action.methods` | HTTP methods it takes | `reachable` |  |
| `action.params` | parameters of the path | nothing: custom actions are not called unless they activate something |  |
| `action.model` | model class of the controller | nothing: names the source, not a behaviour |  |
| `action.source` | how it was derived | nothing: tells the origin, not a behaviour |  |
| `action.gaps` | where it is uncertain | nothing: a gap is the statement that something is not known |  |
| `action.done` | answers of an activation that mean success | `activation` | take these for success, else only ok |
| `action.service` | what the activation starts and stops | `activation` | after failed: off and not running is success; after ok: on and stopped means activate once more, then report |
| `field.type` | class of the field | nothing: names the source; what it does is stated by the other keys |  |
| `field.base` | core class below it | nothing: names the source; what it does is stated by the other keys |  |
| `field.read_shape` | form of the value in an answer | `shape` | read a select by its selected keys, rows as a list of objects |
| `field.multiple` | takes several keys | `multiple` | a list; where absent, refuse several |
| `field.required` | the empty value is refused | `required` | refuse the empty value |
| `field.volatile` | read only: the firewall works the value out when it is read (a counter, an expiry date); one that is sent is ignored, unless input | `inert` | offer it as an output, not as a setting, unless input |
| `field.stored_in` | the value is kept elsewhere, maybe in another object too | `offered` | an ordinary field; warn when both places are managed |
| `field.input` | not stored, but used while the entry is stored | `input` | offer it as write-only, send it with an add, never compare it |
| `field.list` | a list, its separator, and whether the order is kept | `order` | an ordered list or a set |
| `field.rows` | a list of objects and its members | `member` | check every member before writing; the firewall names none |
| `field.server_set` | read only: the firewall gives the value itself (an id); one that is sent is ignored | `inert` | offer it as an output, not as a setting |
| `field.numbered` | an entry without it gets a number of its own | `minimum` | offer it, and take the firewall's number where none is given |
| `field.write_only` | get returns it empty | `write-cycle` | do not compare it on read-back; treat it as a secret |
| `field.empty_ignored` | the empty value leaves the stored one | `empty-kept` | refuse to clear it |
| `field.empty_filled` | for the empty value the firewall makes one up | `empty-filled` | send it empty with an add that has no value for it, keep the value read |
| `field.default` | value of a new entry | `shape` | use it for a plan, not for a request |
| `field.options` | the static options | `option` | refuse others only where the list is complete |
| `field.relations` | lists whose entries it names | `offered` | resolve references, and send an id the firewall offers |
| `field.limits` | what its value is checked for | `minimum` | check before sending; see the keys below |
| `field.constraints` | raw settings of the model | nothing: the source of limits, which are tried |  |
| `field.gaps` | where the field is uncertain | nothing: a gap is the statement that something is not known | as for operation.gaps |
| `limits.minimum` | smallest number | `minimum` | compare as a decimal number |
| `limits.maximum` | largest number | `maximum` | compare as a decimal number |
| `limits.pattern` | form of the whole value | `mask` | the first match must be the whole value |
| `limits.bytes` | the pattern and the length count bytes | `mask` |  |
| `limits.min_length` | shortest value | `mask` |  |
| `limits.max_length` | longest value | `mask` |  |
| `limits.per_element` | the pattern holds for each element | `mask` |  |
| `limits.forbidden` | characters that are refused | `forbidden` |  |
| `limits.offered` | only keys the firewall offers now | `not-offered` | read the offered keys first |
| `limits.case` | stored in this case | `case` | compare the converted value |
| `limits.write` | how the value is converted before it is stored | `write` | compare the converted value |
| `limits.unreviewed` | code forms only the probes confirmed | nothing: says what the evidence is |  |
| `limits.format` | form of value its class takes | `format` | check the kinds it knows, leave others to the firewall |
