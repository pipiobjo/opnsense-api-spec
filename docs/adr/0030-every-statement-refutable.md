# 0030: No statement without a check that can refute it

Status: implemented (generator 0.36.0, 2026-12-17)

## Context

[ADR 0020](0020-every-claim-probed.md) held every *rule about values* to a probe.
Statements of another kind were left out of the test, because the data itself
said that there was nothing to test: fields the firewall sets, fields it does
not store, fields an endpoint overwrites, forms that store nothing, and the
toggle of an entry. A wrong one could not show. It did not for months:

- the order of firewall rules was "set by the firewall" (corrected in 0.34.0);
- the outbound NAT mode, the groups of a user and the instances of a WireGuard
  peer were "not stored". They are, in another place;
- the password of a user was "set by the endpoint". It is, when one was sent;
- what a certificate is issued with was "not stored", which is true, and not all.

One kind of error the data could not even express: a controller that reads the
request itself. **A WireGuard peer whose name is changed without its instances in
the request is taken out of all of them**, and the answer is "saved".

None of this is new in OPNsense: the code is the same in 25.7.

## Decision

1. **`internal/capability/statements.json` lists every key of the data** with the
   check that tries to refute it, or the reason why nothing can.
   `TestEveryStatementListed` fails for a key that is missing, and for a check
   that does not exist. [statements.md](../statements.md) is made from it and
   says what a consumer has to do because of each.
2. New checks of the contract test:
   - `inert`: a value is written to every field said to take none, and the whole
     object is compared. A refused value is replaced by one the field accepts;
   - `omit`: after every accepted round of probes another field is written alone,
     and the values just stored have to be there still;
   - `toggle`, `not-stored`, and `input`: a certificate is issued with chosen
     values and parsed.
3. A gap such as `custom-save` explains a value that reads back differently. It
   never explains a finding of these checks.
4. New keys: `stored_in` and `input` of a field, `may_compute` and `sends` of an
   operation; `needs` now also for changes of ordinary entries.
5. What no rule can tell from the code is listed by hand
   (`internal/model/elsewhere.go`, `internal/ir/requests.go`). The checks above
   find what is missing there.

## Consequences

- A new field of this kind in a future release fails the contract test until
  somebody reads its code. That is wanted: the alternative is data that is wrong.
- A consumer offers more, and has to send more: see `needs`.
- Not refutable are statements about the origin of the data (class names, how it
  was derived) and the gaps, which say that something is not known.

## Evidence

Before the corrections, 26.7.11: of 148 fields said to take no value, 114 took
none. After them none of the remaining ones takes a value, on all three series; a
value for the six audit fields of the firewall rules on 26.7 ends in HTTP 500. No
field outside `needs` loses its value when it is left out.
