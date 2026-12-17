# 0029: Activations are called, and proven where a service is behind them

Status: implemented (generator 0.35.0, 2026-12-17)

## Context

[ADR 0024](0024-activation-endpoints.md) derived from names which endpoints
activate a change, and the contract test called none of them. "Written" meant
stored and read back; whether `apply` is the right endpoint, what it answers,
and whether anything happens was not checked.

OPNsense's web pages know the answer: each names the endpoint its Apply button
calls. Comparing all 251 pages of 26.7.11 with the data showed that the names
were right (540 of 603 endpoints that appear on a page with an activation agree
exactly; the others are mostly pages without one), and what they cannot show:

- **Settings that take effect as a scheduled job.** ACME's automatic renewal
  and HAProxy's maintenance jobs are created by `fetchCronIntegration`, which
  the page calls after saving. `service/reconfigure` answers "ok" without it,
  and no certificate is ever renewed.
- **Lists that must be downloaded.** A newly enabled intrusion detection ruleset
  and a remote access list of the proxy have no content until
  `ids/service/updateRules` and `proxy/service/fetchacls` run.
- **A switch that is no setting.** IPsec's `general.enabled` answers "saved" and
  stores nothing; only `ipsec/connections/toggle/1` switches the service on.
- **An activation that can only fail.** os-hw-probe names a configuration
  template it does not bring, so its `reconfigure` is always HTTP 500. Its page
  never calls it.

## Decision

0. Since 0.38.0 the generator compares the pages itself
   ([ADR 0032](0032-web-pages-as-a-source.md)), which found two more follow-ups.
1. The four follow-ups are listed in `internal/ir/followup.go` and appended to
   `apply_more`. They are reviewed by hand: nothing in the API code ties them to
   the stored values, and the pages are not part of the input of the generator.
2. An activation that does not say "ok" carries `done`: the key and every value
   that means success. "no change" is one.
3. A `reconfigure` carries `service`: where its state is read, and the field or
   the endpoint that switches it.
4. os-hw-probe's settings have no `apply`.
5. The contract test calls every activation, after the settings were written and
   restored and before any entry is. With a
   service behind it, the service is switched on and off, and its status has to
   follow. The two job activations have to create and delete the job, and the
   ordinary activation must not have done so before. Everything else has to
   report success.

## Consequences

- With the service off and not running, several activations answer "failed",
  because there is nothing left to stop (IPsec, nginx, OpenConnect, Dnsmasq,
  syslog). That is no failure of the change. A consumer that gets "failed" reads
  the switch and the status: off and not running is what was asked for.
- **On 25.7 and 26.1 "ok" does not mean that the service runs**: `reconfigure`
  answers it also when the start failed. 26.7 answers "failed" with a reason.
  Only the status tells on every series.
- Monit on 25.7 and 26.1 is such a case: its first activation ever answers "ok"
  and starts nothing (its check prints a new id first, which OPNsense takes for an
  error); the second one starts it. The test activates a second time and notes it.
- An activation can take minutes: it waits until the service has stopped (Zabbix
  proxy about 120 s, netdata 15 s). A consumer needs a generous time limit.
- A service that cannot start on the test VM (it needs a vendor's account, a
  UPS, a VPN server) is `skipped` with the reason, not passed.
- A reader that ignores `done` takes "no change" for a failure: loud, not silent.
- Still not shown: that a service takes over each single field, and that a
  download brings the rules, because the test VM has no way to the internet.

## Evidence

Test VM with 26.7.11 and 70 plugins, 2026-12-17: with ACME enabled and automatic
renewal on, the list of scheduled jobs was unchanged after
`acmeclient/service/reconfigure` and `cron/service/reconfigure`, and had the job
after `fetchCronIntegration`. HAProxy the same.
