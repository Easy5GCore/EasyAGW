# EasyAGW management API (easyagw-api)

`https://<MGMT_IP>:8443/api/v1/`, one process per node, same envelope, jobs, settings flow, owner claim and certificate
pin as the EasyCore-ePDG kit's API, so EasyManager drives both the same way.

- Auth: `Authorization: Bearer <owner token>` (prefix `eagw_`). Open: `GET /health` and the owner claim routes. **local**
  means the caller is the node itself (loopback or the root socket).
- Errors: `application/problem+json` `{"title","status","code","detail"}`. A daemon that does not answer is `503 twag.down`.
- Long work (restart, apply, upgrade, restore apply) is a job: `202 {"job_id"}`, then `GET /jobs/{id}`.
- Every route below is covered by a test; `TestDocsListEveryRoute` fails when a route is missing from this table.

## Routes

| Method and path | Purpose | Permission |
| --- | --- | --- |
| `GET /health` | liveness of the API (the gateway's own health is `GET /ha/health`) | open |
| `POST /owner/claim/hello`, `POST /owner/claim` | claim the node with the one-use code (or the claim-at-birth preseed) | open (code) |
| `GET /owner` | the owner record's public part | open |
| `POST /owner/code` | make a one-use owner code (1 hour) | local |
| `PUT /owner` | EasyManager's record: name, version, URL, nodes, caller addresses | owner |
| `POST /owner/rotate` | rotate the owner token | owner |
| `POST /owner/release` | give the node back (audited) | owner or local |
| `GET /owner/nodes` | this node (and its pair partner): letter, name, URL, certificate pin | owner |
| `POST /owner/pins/ack` | acknowledge a staged API certificate's pin | owner |
| `POST /auth/login` | sign in with a username and password; returns a session bearer token | open (rate-limited) |
| `POST /auth/logout` | end the caller's session | owner or session |
| `GET /auth/me` | who the caller is: username, role, `via` (owner or session), must-change | owner or session |
| `POST /auth/password` | change the signed-in account's own password | session |
| `GET /users`, `POST /users` | list admin accounts; add one | admin |
| `PATCH /users/{name}`, `DELETE /users/{name}` | change (role, enabled, password) or remove an account | admin |
| `GET /status` | node, `version` (the daemon's), `role`, kit revision, units, floating state, `access` (default mode, RadSec, `active_by_access_mode`, `tunnels`), `twag` (the daemon's whole status: STa, S2a, gtp0, listeners, sessions, APs), `pending` network change | owner |
| `GET /version` | API and kit versions | owner |
| `GET /jobs`, `GET /jobs/{id}` | jobs | owner |
| `GET /settings`, `PUT /settings` | the site keys: values, validation, hash, hand-edit detection | owner |
| `POST /settings/apply`, `/settings/confirm`, `/settings/revert` | render and apply; network changes need the confirm | owner |
| `POST /settings/kept/{path}` | adopt or discard a kept `<file>.new` | owner |
| `GET /files`, `GET /files/{path}`, `PUT /files/{path}` | the managed files (secrets masked), hand edit | owner |
| `GET /services`, `POST /services/{name}/{start,stop,restart,reload}` | the kit's units | owner |
| `GET /logs`, `GET /logs/stream` | the journal, tailed or followed | owner |
| `POST /backups/full` | age-encrypted backup `{"passphrase"(12+), "store"?}`; without `store` the file is the answer, with `store` it is kept on the node (newest 10) and `201 {name,bytes,sha256,created}` is the answer | owner |
| `GET /backups`, `GET /backups/{name}`, `DELETE /backups/{name}` | the backups kept on the node: list, download, delete | owner |
| `POST /backups/inspect` | mock restore (multipart `file`, `passphrase`): decrypt, verify every checksum, list per file `new`/`same`/`differs` and `restorable`; writes nothing | owner |
| `POST /restore` | restore (multipart `file`, `passphrase`, `apply=true`, or `dry_run=true` for the mock restore above) | owner |
| `GET /upgrade`, `POST /upgrade`, `POST /upgrade/rollback` | upgrade `{"ref","expected_commit","dry_run"}` (the ref must resolve to that commit); roll back to the kept build | owner |
| `GET /tls`, `POST /tls/stage`, `DELETE /tls/stage`, `POST /tls/activate` | rotate the API's own certificate; activate needs the pin acknowledged (`/owner/pins/ack`) | owner |
| `GET /radsec`, `POST /radsec/stage`, `DELETE /radsec/stage`, `POST /radsec/activate` | the RadSec server certificate, key and client CA | owner |
| `GET /metrics` | the daemon's Prometheus text (for EasyManager's metrics push) | owner |
| `GET /twag/metrics` | the same text under the gateway's prefix | owner |
| `GET /metrics/node` | the host's node-exporter text | owner |
| `GET /metrics/summary` | the counters of the monitoring plan as JSON (below) | owner |
| `GET /twag/status` | the daemon's status unchanged | owner |
| `GET /twag/sessions` | sessions: filters `imsi msisdn mac apn ap ssid state access_mode q`, paging `limit` (1-10000) `offset`; answer `{count,total,offset,sessions[]}` | owner |
| `POST /twag/sessions/{imsi}/release` | S2a Delete Session, auth cache entry, RADIUS Disconnect-Request to the AP | owner |
| `POST /twag/sessions/{mac}/disconnect` | the same, looked up by MAC | owner |
| `GET /twag/aps` | APs seen: source IP, `name` (the AP group), NAS-IP, NAS-Identifier, SSID, BSSID, first/last seen, auth and accounting requests, `auth_ok`, `auth_fail`, challenges, sessions, `dm` (Disconnect/CoA `ack nak timeout error`, last result) | owner |
| `GET /twag/tunnels` | `{enabled,count,tunnels[]}` with counters and sessions per tunnel | owner |
| `GET /twag/events` | history: `?after=N&limit=` is the feed (below); `?since_id=&type=&limit=` the newest-first list | owner |
| `POST /twag/restart` | restart the daemon (a job) | owner |
| `GET /twag/live` | the typed live configuration (below) | owner |
| `POST /twag/live/plan`, `PUT /twag/live` | validate and plan a typed change; apply it with the plan's `plan_id` | owner |
| `GET /twag/passpoint`, `PUT /twag/passpoint` | the Passpoint profile generator's data (below) | owner |
| `GET /twag/config`, `POST /twag/config/validate`, `POST /twag/config/review`, `PUT /twag/config` | the daemon's whole config file (raw YAML, secrets masked unless `redact=0`); a change needs the `plan_id` of its review | owner |
| `GET /ha`, `GET /ha/status` | the pair controller's view: `{"paired": false}`, else `{paired, stale, role, status {role, eligible, not_eligible, peer {role, management, eligible}}, peer {name, management, loopback}}`; `error` and `stale` when the controller does not answer | owner |
| `GET /ha/health`, `POST /ha/role` | health for the pair controller; set the daemon's role | owner |
| `POST /ha/switchover` | `{"target": "a"\|"b"}` (optional) hands the active role over; a target that is active already changes nothing; `409` with the controller's reason when refused | owner |
| `POST /ha/leave` | `{"acknowledge": true, "force": false}` takes this node out of its pair. The active node is dissolved (it stays, as a single node that keeps serving; only while the peer is gone); any other node leaves (it serves nothing afterwards, nothing is redeployed; `force` when the peer is silent or reports this node lost). Checked first with a dry run: `409` `ha.refused` or `ha.leave_needs_force`; else `202` `{job_id, operation: "leave"\|"dissolve"}` | owner |
| `GET /ha/cluster` | the whole stack's cluster model (`easycore.cluster/v1`), for the shared HA diagram: the core's model (read over the stored cluster source) with this gateway's own pair overlaid, fresher than the core's poll; its own pair and the rest Not Known when no source is set or the core cannot be read. Only this gateway's own pair is switchable here | owner |
| `GET /cluster/source`, `PUT /cluster/source`, `DELETE /cluster/source` | where to read the core's cluster model for the diagram: `GET` returns `{addresses, ca_set, token_set}` (the token is never returned); `PUT` sets `{addresses, ca_pem, token}` (EasyManager sets it when it owns the gateway); `DELETE` stops reading | owner |
| `GET /ha/pairing` | `{"session"?: {phase, stage, peer_address, checks[{name, ok, warning, detail}], error}}` | owner |
| `POST /ha/pairing/offer` | on the node that joins: make a one-time join code `{id, state, code, fingerprint, expires}` | owner |
| `DELETE /ha/pairing/offer` | cancel the join code | owner |
| `POST /ha/pairing/session` | on node a: `{mode: "pair"\|"replace", peer_address, fingerprint, code, upstream_rid, own {id, hostname, management, transit, loopback, link}, peer {...}}`; greets node b, runs the pre-checks and the dry run, changes nothing; answers the session (`phase: "checked"`) | owner |
| `POST /ha/pairing/session/confirm` | run the pairing: adopt, bundle, send, follow node b's join; answers the session | owner |
| `POST /ha/pairing/session/retry` | resume a failed session at the stage it failed in | owner |
| `DELETE /ha/pairing/session` | forget the session (`409` while it runs) | owner |
| `GET /ha/pairing/peer-certificate` | `?address=IP`: the fingerprint and subject of the other node's certificate (TLS handshake only) | owner |
| `POST /ha/pairing/peer/hello`, `POST /ha/pairing/peer/bundle`, `POST /ha/pairing/peer/retry` | node to node: node a proves the join code, sends the sealed bundle, asks for the join to run again | join code |
| `GET /ha/pairing/progress` | the join on this node `{kind, state, error, steps[{name, state}]}`; node a reads it without a token; no secrets | open |

The join code is valid 15 minutes, is used once and is burnt after 5 wrong proofs. Other pair operations (`/ha/maintenance`, `/ha/dissolve`, ...) are not in this API yet.

## Owner claim (everything by API, no SSH)

Same flow as the ePDG kit. Three ways in, all without a shell:

1. **Claim at birth (EasyManager creating the node).** EasyManager makes the owner preseed (a verifier of a secret it keeps,
   its name and URL, the caller addresses, an expiry of 2 hours at most) and the install runs
   `deploy/install.sh ... --owner-preseed FILE`. On its first start the API turns it into the node's offer, bound to the
   certificate it just made. EasyManager claims with its secret, `POST /owner/claim/hello` then `POST /owner/claim`, and
   learns the certificate pin from the authenticated reply. No code is read out.
2. **A one-use code through the hypervisor's guest agent.** For an existing node: the hypervisor API's guest-agent exec
   runs `easyagw-api owner-code -json` as root and returns `{"code","expires","address","fingerprint"}` (code prefix
   `eagw-owner1:`, valid 1 hour, one use). EasyManager claims with it and compares the fingerprint. The CLI asks the running
   API through its root socket (`/run/easyagw-api/local.sock`, 0600 in a 0700 directory); it makes the code itself when the
   API is down.
3. **`POST /owner/code` from the node itself** (loopback only; any other caller gets `403 owner.local`).

A node owned already answers `409 owner.owned` to a new code; `POST /owner/release` (owner token) or
`easyagw-api owner-release` (root) gives it back. Each node of a pair is claimed with its own code or preseed.

## Typed live configuration (`/twag/live`)

The daemon's file has two owners: the site file (`deploy/site.env.example`) renders the site keys, and the daemon's config
API owns the **live** keys, which an install keeps (`easyagw-api yaml-live`): `ssids`, `radius.clients`, `logging.level`,
`access.dhcp.pcscf_option_120`, `passpoint`, `gtp.control_echo`, `gtp.user_echo`.

`GET /twag/live` answers

```json
{"doc": {
   "ssids": [{"ssid":"Hotspot","apn":"wifi","wifi_mode":"internet_via_epdg","vlan_id":0,"access_mode":"","ambr_uplink_kbps":0,"ambr_downlink_kbps":0}],
   "ap_groups": [{"name":"ap-lobby","source":"192.0.2.10","secret_set":true,"access_mode":""}],
   "dhcp": {"pcscf_option_120": false},
   "logging": {"level": "info"},
   "timers": {"s2a": {"control_echo": {"enabled":true,"interval_seconds":60,"timeout_seconds":5,"max_failures":3}, "user_echo": {}}},
   "passpoint": {}},
 "site": [{"key":"radius.vlan_id","value":0,"setting":"ACCESS_VLAN","note":"..."}],
 "editable": ["ssids","ap_groups","dhcp","logging","timers","passpoint"],
 "hash": "<sha256 of the file>", "restart_required": []}
```

- AP secrets are never returned (`secret_set` only). On a change an AP group with no `secret` (or `"<unchanged>"`) keeps the
  secret of the group of the same `name`; a new group needs one.
- `site` lists the keys of the file the site file owns (RADIUS options, the default access mode, tunnel limits, the STa and
  S2a peers) read-only, with the setting that owns each. They change with `PUT /settings` and apply. A `PUT /twag/live` that
  names one is refused (`422 twag.live.site_key`), because the next install would write the site file's value back.
- STa has no timer keys (the Diameter watchdog and reconnect are fixed in the daemon); the S2a echo timers are
  `timers.s2a`. A change to them needs a restart (the plan lists it under `restart_required`).
- Change flow: `POST /twag/live/plan {"doc": {...only the sections to change...}}` returns the validation (`valid`, `error`),
  the secret-masked `diff`, `live[]`, `restart_required[]` and `plan_id`; `PUT /twag/live {"doc", "plan_id", "dry_run"?,
  "restart"?}` applies exactly that document over exactly that file (`409 config.not_reviewed` otherwise). Sections left out
  stay as they are. `restart: true` restarts the daemon (a job, `restart_job_id`) when the plan needs it.

## Events feed (`GET /twag/events?after=N&limit=`)

Same shape as the ePDG's `GET /events`, so EasyManager's history ingest reads both:

```json
{"boot_id":"9f2c41d07ab35e18","next":4,"lost":0,"events":[
 {"seq":1,"at":"2026-12-31T10:00:00Z","id":1,"time":"2026-12-31T10:00:00Z","type":"auth","result":"success","imsi":"001010000000001","mac":"aa:bb:cc:dd:ee:01","ssid":"Hotspot","ap":"ap-lobby"}]}
```

Oldest first. Pass `next` as `after` of the next call (with nothing new, `next` equals `after`). `boot_id` changes at every
daemon start and `seq` restarts at 1 with it: a poller that sees a new `boot_id` starts again from `after=0`. `lost` counts
the events the ring (10000, in memory) overwrote before the poller read them. Types: `auth attach detach recovery admin ha config`;
`id` and `time` repeat `seq` and `at`.

## Passpoint profile data (`/twag/passpoint`)

Inputs for EasyManager's Passpoint Profiles generator. **The gateway does not enforce any of it**: a live setting that only
feeds the generator. `GET` answers the daemon's computed data and, under `config`, the editable section; `PUT` takes the
whole section (validated by the daemon, applied live).

Editable section (`passpoint`): `operator_friendly_names[{lang,text}]`, `domains[]`, `hessid` (MAC), `roaming_consortium[]`
(6 or 10 hex digits, optional), `venue{group,type,names[{lang,text}]}`, `nai_realms[{realm,eap_methods[]}]` (empty: derived).

Computed (`GET`): `enforced:false`, `realm` (`twag.realm`), `plmn{mcc,mnc,mnc_length,plmn_id}` (from `twag.mcc`/`twag.mnc`; the
MNC length is the length of the configured string, `"01"` is 2 digits), `nai_home_realm` (`wlan.mnc<3 digits>.mcc<mcc>.3gppnetwork.org`),
`nai_realms[{realm, eap_methods[{method,name,credential_type,credential,hostapd}], hostapd}]` with EAP-SIM (18, credential
`SIM` `[5:1]`), EAP-AKA (23, `USIM` `[5:2]`) and EAP-AKA' (50, `USIM` `[5:2]`), `roaming_consortium[]`, `venue`, `domains[]`,
`operator_friendly_names[]`, `hessid`, `hostapd{nai_realm[],roaming_consortium[],venue[],domain_name,hs20_oper_friendly_name[],anqp_3gpp_cell_net,hessid}`
(ready `hostapd.conf` lines), `warnings[]`.

## Metrics summary (`GET /metrics/summary`)

JSON from the daemon's counters: `role`, `uptime_seconds`, `sessions{by_state,active_by_wifi_mode,active_by_access_mode}`,
`attach{success,failure,by_wifi_mode}`, `detach{by_reason}`, `eap{challenge,success,failure,failure_by_cause}`,
`sta{up,der_ok,der_error,der_avg_seconds}`, `s2a{create_ok,create_failed,create_failed_by_cause,create_avg_seconds,delete,echo_up,echo}`,
`gtp0{packets,bytes,errors (by rx/tx),error_indications}`, `dhcp{by type}`, `auth_cache{hit,miss}`,
`radius{aps[{ap,access_requests,accounting_requests,accept,reject,challenge,auth_failure_rate}],dropped}`,
`dm{disconnect|coa: {ack,nak,timeout,error}}`, `access_mode_sessions`, `radsec`, `tunnel_events`, `config_reloads`, `time`.
All values are counters since the daemon started (gauges for `sessions`, `echo_up`, `sta.up`); rates are EasyManager's to compute.

## Daemon admin API (behind this one)

`127.0.0.1:8085`, bearer token file, JSON errors `{"error":{"code","message"}}`. EasyManager does not call it; this API
proxies it. `GET /health` (open, for the HA hook), `GET /status`, `GET /sessions`, `GET /aps`, `GET /tunnels`, `GET /events`,
`POST /sessions/{imsi}/release`, `POST /sessions/{mac}/disconnect`, `GET|PUT /config`, `POST /config/validate`,
`GET /passpoint`, `GET /ha`, `POST /ha/role`, `GET /metrics`. A session carries `dns` and `dns_source`: `pco` when the PGW's
Create Session Response PCO had DNS servers (handed out by DHCP), `static` for the `access.dns` fallback (`ACCESS_DNS`).
