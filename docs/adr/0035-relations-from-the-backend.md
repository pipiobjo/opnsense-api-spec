# 0035: Relations from the backend (configd actions and device hooks)

Status: accepted 2026-12-25, implemented (generator 0.45.0)

## Context

[ADR 0034](0034-relations-from-field-classes.md) derives which entries a
field names from the code of its field class. Where the class takes its
options from the backend, that code says nothing: `JsonKeyValueStoreField`
runs the configd action its model names (`ConfigdPopulateAct`), and the
device fields (the device of an interface assignment, the parent of a
VLAN, the interface of a packet capture) run `configd interface list
assign-opts` or `ifconfig`. With generator 0.44.0 these 40 fields of
26.7.11 carried the gap `references-unknown`, among them fields a
consumer orders its writes by: the gateway of a static route and of a
firewall rule, the members of a gateway group, the device an interface
assignment takes (a VLAN, a LAGG, a bridge), the parent of a VLAN (a
LAGG).

The generator read only the MVC application (`mvc/app`). The actions
(`service/conf/actions.d`), the scripts they run (`opnsense/scripts`) and
the plugin hooks that register devices (`etc/inc/plugins.inc.d`,
`<name>_devices()`) are in the same packages.

## Decision

1. The pipeline unpacks the actions, the scripts and the plugin hooks of
   every package into `backend/` beside the MVC sources
   (`model.BackendDir`, paths as below `/usr/local`).
2. Each action is a code unit: its settings without those that change
   no result (`message`, `description`, `cache_ttl`) and the script it
   runs without comments and licence docstring. `pluginctl` is no part of
   it: a dispatcher whose mode the action names (`-D` the devices of the
   running system, `-x` the sections plugins synchronise); a change
   elsewhere in it changes no options. Each device hook is a code unit
   with the functions of its file it calls; where it reads a model method,
   that method too (IPsec VTIs).
3. Their forms are reviewed like the classes' (ADR 0034): the tables
   `configdRefs`, `hookRefs` and `fileRefs` (`internal/model/backend.go`)
   hold the hashes and a description per action, hook and source file. A
   form nobody reviewed keeps the description, marked `unreviewed`, and
   the contract test confirms it. A form that names nothing cannot be
   confirmed: unreviewed, it leaves `references-unknown`. So does an action
   or a hook nobody described (a new plugin registering devices).
4. Descriptions:
   - `gateways.php` (`interface gateways list`): the gateways by name;
     with `-l` not the disabled ones, with `-g` also the gateway groups by
     name; before 26.7 the groups are legacy entries
     (`config: gateways.gateway_group`). Besides, it offers `Null4`,
     `Null6` and the dynamic gateways of interfaces with a dynamic address
     (`WAN_DHCP6`), which are no entries.
   - The device lists: what the hooks register by name. Of the core: the
     bridges, GIF and GRE tunnels, LAGGs, VLANs and wireless clones by
     their device field, PPP links (`config: ppps.ppp`), and since 26.7.4
     the implied wireless clones (an assignment's device with `_wlan`); of
     the plugins in core: IPsec VTIs (`ipsec<reqid>`), loopbacks
     (`lo<deviceId>`), OpenVPN instances and legacy servers and clients
     (`ovpns<vpnid>`, `ovpnc<vpnid>`), TAP devices, VXLANs
     (`vxlan<deviceId>`) and the enabled WireGuard instances by device.
     Hooks of other plugins register devices of running services by
     pattern only, no entries. Hardware devices are no entries.
   - The parent of a VLAN takes, besides the model's own VLANs, the
     devices of the running system except VLANs, loopback, enc, pflog,
     pfsync and point-to-point devices: of the device lists no GIF, GRE,
     PPP or IPsec devices, and OpenVPN devices only in tap mode.
   - Locales, time zones, shells, ciphers, TLS groups, DHCP option codes,
     syslog facilities, HA sync sections, wireless adapters and regulatory
     domains, the divert socket and the categories of a downloaded proxy
     blacklist name nothing.

## Consequences

- 26.7.11: 36 of the 40 fields lose `references-unknown`: 10 gain
  relations (8 gateway fields, the device of an assignment, the interface
  of a packet capture), the parent of a VLAN gains the device lists
  besides its own VLANs, 25 name nothing. 4 fields keep the gap; none of
  them takes options from the backend: `AddParentDevices` (IDS, Monit)
  offers the parents of VLANs and LAGG members, `AllowDynamic S` (the
  proxy's interfaces) offers a dynamic assignment only with an address,
  and the captive portal's authentication servers offer the single
  sign-on providers of their classes.
- The contract test writes, names and deletes entries for these fields
  too. A prerequisite entry is now written as the value its relation
  names (`prerequisiteValue`: key, prefix, suffix), not as its UUID; the
  deletion check finds the value offered by the relation's key first
  (`keyOf`).
- Older releases: before 26.7.4 an implied wireless clone was an
  assignment with wireless settings, which no filter expresses; those
  releases have no relation for it.
- The data changes for every release (generator 0.45.0).

## Evidence

- Forms over the sources of all 36 releases from 25.7 to 26.7.11
  (`OPNSENSE_FORMS=.cache/src go test -run TestForms -v ./internal/model/`,
  2026-12-25): 32 forms of 19 actions, 1 source file, 22 forms of 12
  hooks, all reviewed by their diffs. Only the gateway list changes its
  meaning (the groups model and `-l` from 26.7) and the core device hook
  (implied wireless clones from 26.7.4); all other differences are
  labels, icons, spelling, the script's location or its output grouped
  (dnsmasq DHCP options from 25.7.7).
- Measured on 26.7.11p3 (2026-12-25, test VM, slot 78): with a gateway, a
  disabled gateway, a gateway group, a VLAN, a LAGG, a bridge, a
  loopback, a VXLAN, GIF and GRE tunnels, a TAP device, a WireGuard
  instance and OpenVPN instances in tun (server) and tap (client) mode:
  - the device of an assignment offered all of them at once, before
    any apply (`bridge0 gif0 gre0 lagg0 lo1 ovpnc2 ovpns1 tap01 vlan01
    vxlan1 wg3`), and the hardware without the LAGG's member;
  - the parent of a VLAN offered, after apply, `bridge0 lagg0 ovpnc2
    tap01 vxlan1 wg3` and the own `vlan01`, not `gif0 gre0 ovpns1 lo1`;
  - a route's gateway offered `Null4 Null6 WAN_DHCP6` and both gateways,
    the disabled one too; a rule's gateway also the group; a group's
    member only the enabled gateway and `WAN_DHCP6`.
- Tests: `TestConfigdKey`, `TestActionForm`, `TestConfigdRelations`,
  `TestDevices`, `TestVlanParents`, `TestGatewayNames`,
  `TestLiveRelations`, `TestLiveBackendRelations`,
  `TestWriteCyclePrerequisiteByKey`, `TestKeyOf`; 18 mutants in
  `internal/mutation`.

## Amendment 2026-12-25: how long a new entry is not offered (generator 0.47.0)

`cache_ttl` changes no entries an action names, but when a new one shows:
configd answers from its cache for that many seconds. Measured on
26.7.11p3: a gateway made reaches a firewall rule's, a static route's and
a gateway group's options after up to 20 seconds (`interface
gateways.list`, `cache_ttl:20`), a loopback made reaches an interface
assignment's devices after up to 60 (`interface list.assign-opts`,
`cache_ttl:60`); a write naming them before is refused as not offered. The other way round, an entry deleted is still offered as long: an interface assignment made then takes a bridge that no longer exists (seen in the contract test on 26.7.11p3).
A relation from a configd action carries the action's `cache_ttl` as
`cache` (seconds); it stays out of the form. The contract test sends a
write that names an entry it just made again until then, and waits for
the entry to be offered before it names it (`TestActionCache`,
`TestWaitsForTheCache`).
