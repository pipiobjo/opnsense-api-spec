# 0024: Activation endpoints from the service class

Status: accepted 2026-12-08, implemented (generator 0.18.0)

## Context

Saved changes take effect only when an activation endpoint runs (`apply`
in the data). The generator took the controller's own `apply` or
`reconfigure` action, else the module's `service/reconfigure`. The
review board of 2026-12-07 (finding RB-03) showed that this is wrong or
incomplete for six offered resources: Maltrail's server and Shadowsocks'
local client are activated by their own service controllers
(`serverservice`, `localservice`), not by the module's `service`; Unbound's
blocklists and Bind's and dnscrypt-proxy's DNSBL need the service action
`dnsbl`; Unbound's settings need `reconfigureGeneral` (DNS reload and DHCP
restart besides the reconfigure). A consumer reported "applied" while the
blocklist or the server stayed inactive.

## Decision

1. A service controller's `$internalServiceClass` names the model its
   `reconfigure` activates. A model with exactly one such controller is
   activated by it; the controller's own action still comes first, the
   module's `service/reconfigure` last.
2. `apply_more` (a new key of the API variant) lists further actions of the
   module's service controllers that activate changes of the model, called
   after `apply` in path order: an action named after the model class, after
   the first segment of the model path, or for settings of the whole model
   after a top-level section, as is or prefixed with `reconfigure`.
3. Not by code flow: an action that instantiates the model is not taken,
   because such actions also only read it (WireGuard's `show`, c-icap's
   `checkclamav`) or do something else with it (ProxySSO's
   `createkeytab`, which must not run after every change).

The name rule follows OPNsense's convention; which page calls which
action is in the views, which the generator does not read.

## Consequences

- On 26.7.10 exactly the six resources changed: two `apply`, four
  `apply_more` (Unbound blocklists and settings, Bind DNSBL, dnscrypt-proxy
  DNSBL).
- Readers of format 1 that do not know `apply_more` keep calling `apply`
  only, as before. The Go client must accept `apply` paths of another
  service controller of the module before data with them is published
  (its path rule allowed only `service` and the resource's own
  controller).
- Not verified: the contract test saves without activating (activating
  sample values cut a test VM off on 2026-12-07); whether an activation
  has the intended effect is not checked anywhere.

## Evidence

`TestParseServiceClass`, `TestApplyFromServiceClass`; three mutants in
`internal/mutation`. 26.7.10 built with 0.17.0 and 0.18.0 compared
endpoint by endpoint: the six changes above, nothing else.
