# 0032: The web pages as a second source for what is missing

Status: implemented (generator 0.38.0, 2026-12-17)

## Context

The API code does not say which call makes a change effective; OPNsense's web
pages do. They were compared with the data by hand once
([ADR 0029](0029-activation-proven.md)), and the comparison was incomplete. Read by
the generator, the same pages showed at once:

- os-acme-client also calls `fetchHAProxyIntegration`: without it the integration
  with HAProxy is switched on and makes none of the entries it needs;
- **os-tinc's `reconfigure` only writes the configuration file** and says "ok". The
  page then calls `restart`, which makes the change effective;
- **eight whole pages of settings, 212 fields on 26.7.11, were not in the data**:
  FreeRADIUS (general, EAP), Telegraf (general, input, output), Siproxd, Collectd
  and NetFlow. Their controllers create the model themselves, which the generator
  did not read. It called them custom actions, and no report said that settings
  were missing: every count was of what the data describes.

## Decision

1. The packages' views are unpacked with the API code and read by
   `internal/pages`: for each page, what it mentions, and what it calls when
   something is saved or applied (a button with an endpoint, the code run by a save
   or by such a button).
2. A call that is no activation of what the page edits is noted there
   (`ir.Endpoint.PageCalls`).
3. Settings pages whose controller creates the model itself are read from one
   exact form (`internal/controller/ownmodel.go`).
4. **`missing` of a package document names what a fragment has and no resource
   describes**: entry lists, models with settings and no set, and these calls, each
   with a reason from `internal/capability/unconfirmed.json`. The overview lists
   them, and `opnsense-api-spec unconfirmed` fails for one without a reason.

## Consequences

- A new release whose page calls something new shows up by itself.
- The count of confirmed settings says nothing about what is not described;
  `missing` does. Both belong together in every report.
- A view is no contract. It is used to find what is missing, never to derive what
  an endpoint does.
