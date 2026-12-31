# EasyAGW

EasyAGW is the access gateway of the [Easy5GCore](https://github.com/Easy5GCore) stack. It is a Trusted WLAN Access Gateway (TWAG) for Hotspot 2.0 / Passpoint and other 802.1X Wi-Fi access:

- a RADIUS server and EAP relay for the access points (UniFi, Cisco WLC and any RADIUS/802.1X NAS),
- Diameter STa toward the 3GPP AAA,
- GTPv2-C S2a toward the Open5GS SMF/PGW,
- kernel GTP-U (`gtp0`),
- DHCP and an ARP proxy on the AP VLAN.

It adds an admin API, Prometheus metrics, per-AP RADIUS secrets, an SSID policy table, live configuration reload and per-node high-availability identity to the upstream project, so it can run as a managed product daemon.

EasyAGW is a fork of [vectorcore-mobile/vectorcore-twag](https://github.com/vectorcore-mobile/vectorcore-twag) (Apache-2.0). The upstream documentation (architecture, core concepts, session recovery, full config reference) is kept in [docs/UPSTREAM-README.md](docs/UPSTREAM-README.md). See [NOTICE](NOTICE) and [LICENSE](LICENSE).

## Build

```sh
make build            # bin/easyagw, version and commit injected with -ldflags
bin/easyagw -version
make check            # gofmt, vet, staticcheck, go test -race, govulncheck (what CI runs)
```

Go 1.26 or newer. The user plane needs the `gtp` kernel module and `CAP_NET_ADMIN` / `CAP_NET_RAW`.

## Run

```sh
bin/easyagw -c /etc/easyagw/config.yaml            # run
bin/easyagw -c /etc/easyagw/config.yaml -validate  # load and validate the config, then exit
bin/easyagw -version
```

`SIGHUP` reloads the configuration (live keys only). `SIGINT` / `SIGTERM` shut down gracefully.

## Configuration

The EasyAGW example with every new section is [examples/easyagw.yaml](examples/easyagw.yaml); the upstream example is [examples/twag.yaml](examples/twag.yaml). All addresses in the examples are documentation addresses (RFC 5737).

| Section | Purpose |
| --- | --- |
| `radius.secret`, `radius.clients` | one shared secret, or one secret per AP / AP subnet |
| `ssids` | SSID policy: Called-Station-Id SSID to APN/DNN, Wi-Fi Mode, access mode, optional VLAN |
| `access.default_mode`, `tunnel`, `radius.radsec`, `auth_only` | how the Wi-Fi reaches the gateway, see Access modes |
| `admin` | admin API and `/metrics` listener, bearer token file |
| `ha` | node identity (GTP source, Origin-Host) and the role file |

Keys are either live (applied by `SIGHUP` or the API) or site keys (need a restart). The API reports which, in the `restart_required` list of a config apply result.

### Wi-Fi Mode

Each SSID has a mode:

- `internet_via_epdg`: the UE gets internet on the Wi-Fi pool APN; VoWiFi stays on the ePDG.
- `native_ims`: the UE attaches to the IMS APN over S2a; the Create Session Request carries a PCO asking for P-CSCF and DNS addresses, and the P-CSCF list returned by the PGW is stored on the session. Optionally the P-CSCF is also delivered by DHCP option 120.

### Access modes

A site does not need a VLAN to the gateway. The mode is chosen per SSID (`ssids[].access_mode`), else per AP group (`radius.clients[].access_mode`), else `access.default_mode` (default `auth_only`).

| Mode | The AP | The gateway |
| --- | --- | --- |
| `auth_only` (default) | keeps its own network (local breakout) and sends RADIUS (UDP 1812/1813) or RadSec (TCP 2083) to the gateway over any routed path | relays EAP-AKA/AKA' to the AAA over STa and returns Access-Accept with the MSK; accounting is recorded; Disconnect/CoA releases; no S2a, DHCP, ARP proxy or GTP; sends an STR when the session ends |
| `tunnel` | sends its client traffic in SoftGRE / EoGRE (GRE 0x6558) to `tunnel.local_ip` over any IP network | learns one tunnel per AP from its first packet (outer source must be in `tunnel.allowed_source_subnets`) and then does DHCP, ARP proxy and S2a per tunnel as for a VLAN |
| `vlan` | is bridged to the 802.1Q VLAN on `access.interface` | as before |

`tunnel` details:

- Needs the `ip_gre` and `bridge` kernel modules and `CAP_NET_ADMIN` / `CAP_NET_RAW`. The gateway turns `access.interface` into a bridge (no IP address, fixed locally administered MAC) and adds one kernel `gretap` device per AP. `tunnel.local_ip` is a /32 on the host and must answer ping (Cisco and Ruckus APs probe it).
- GRE has no authentication. Keep `allowed_source_subnets` tight, filter UDP-less GRE (IP protocol 47) at the edge, and consider `gre_key`.
- MTU: an inner 1500 byte frame needs an outer path of 1538 bytes (1542 with an inner 802.1Q tag, plus 4 with a GRE key). Where the path is smaller, lower the SSID MTU on the AP. Tunnel ports run at `tunnel.mtu` (1462) and `access.dhcp.interface_mtu` tells phones.
- Inner VLAN: `tunnel.inner_vlan_id` accepts exactly one 802.1Q tag inside the tunnel (0 = untagged). Frames with another tag are dropped.
- Keepalive: ICMP echo to `tunnel.local_ip` is answered by the kernel; the Cisco GRE-in-GRE keepalive is reflected (`reflect_keepalive`, not verified on real gear). A tunnel with no packets for `idle_timeout_seconds` is removed and comes back with the AP's next packet.
- `GET /api/v1/tunnels` lists the tunnels with counters and the sessions per tunnel.

`auth_only` details:

- The AP must be told nothing about VLANs: the Access-Accept carries no VLAN attribute and no address. The client uses the AP's local network.
- RadSec (`radius.radsec`) needs a server certificate and, by default, a client CA that signed the AP/controller certificates. The RADIUS secret on RadSec is the fixed string `radsec` (RFC 6614); Disconnect/CoA go back over the AP's own TLS connection. UniFi Network 8.4+ can use RadSec (Wi-Fi only).
- Without an STR the AAA would keep the user's STa session; the gateway sends one when the session ends (Accounting-Stop, release, or `auth_only.session_timeout_seconds` without accounting) and not when the user simply re-authenticates.
- The gateway reports healthy without S2a/GTP when no mode needs them.

## Admin API and metrics

Loopback by default (`127.0.0.1:8085`), bearer token read from a file. `GET /api/v1/status`, `/sessions` (filters, paging), `/aps` (with Disconnect/CoA results), `/tunnels`, `/events` (`?after=` is the history feed), `/passpoint`, `/health`, `GET|PUT /api/v1/config`, `POST /api/v1/config/validate`, `GET /api/v1/ha`, `POST /api/v1/ha/role`, `POST /api/v1/sessions/{imsi}/release`, `POST /api/v1/sessions/{mac}/disconnect`, and Prometheus `GET /metrics`. All keys, which are live (SIGHUP or API) and which need a restart are documented in `examples/easyagw.yaml`.

## High availability

Run one node active and one standby. The role comes from a role file (`active` or `standby`); the standby binds no RADIUS or DHCP listeners and the node promotes by rewriting the file (or `POST /api/v1/ha/role`). Each node uses its own GTP source address and its own Diameter Origin-Host so the SMF and AAA see two peers.

## Install one node (by API)

One Ubuntu 26.04 VM is installed and then managed entirely by API; nothing needs an interactive shell. The kit lives in [deploy/](deploy/) and is the same one the management API runs for settings, upgrades and rollbacks.

The VM needs two NICs by default: a management NIC (your own netplan, address `MGMT_IP`) and a transit NIC (`TRANSIT_IF`, configured by the kit). `ACCESS_MODE=auth_only` (the default) needs no access NIC and no VLAN: the access points reach the gateway's service address over any routed path. Only `ACCESS_MODE=vlan` needs a third NIC (`ACCESS_IF`) on the access point VLAN, which keeps no address; `ACCESS_MODE=tunnel` needs none either, because the access interface is a bridge the gateway makes for the GRE tunnels. The guest agent (`qemu-guest-agent`) is the only way in before the API exists.

Upgrading a site that ran the VLAN mode before the modes existed: add `ACCESS_MODE=vlan` to its site file (the default is now `auth_only`).

1. Write the site file from [deploy/site.env.example](deploy/site.env.example) (see the site keys below) to `/etc/easyagw-kit/site.env` on the VM (guest agent file write, mode 0600).
2. Fetch the kit pinned to a tag and its full commit, then install (guest agent exec, as root):

   ```sh
   git clone https://github.com/Easy5GCore/EasyAGW /opt/easyagw-src
   cd /opt/easyagw-src
   deploy/install.sh --site /etc/easyagw-kit/site.env --ref v0.1.0 --commit <40-hex commit of that tag>
   ```

   `--ref` needs `--commit`: the install is refused when the ref names another commit (a tag can move, a commit cannot). The script builds the daemon and the API from exactly that commit, installs the unit files, the network files (networkd, FRR OSPF, policy routing), starts the daemon and installs the management API.
3. Get the one-use owner code (guest agent exec): `easyagw-api owner-code -json` prints the code, its expiry, the node's address and the API certificate fingerprint. Where EasyManager creates the node, claim at birth instead: install with `--owner-preseed FILE` and no code is read out. Both are API-only (the hypervisor's guest agent), no SSH; see [docs/MGMT-API.md](docs/MGMT-API.md#owner-claim-everything-by-api-no-ssh).
4. EasyManager (or any client of the shared owner claim) claims the node over HTTPS on `MGMT_IP:8443` with that code and receives the owner token. From here on everything is the API below.

Settings are changed with `PUT /api/v1/settings` and `POST /api/v1/settings/apply`. A change to a network key is applied with a confirm window: if `POST /api/v1/settings/confirm` does not arrive in time, the previous network is put back. Use `deploy/install.sh --print` or `--dry-run` to see exactly what a site file would write.

### Site keys

| Key | Meaning |
| --- | --- |
| `TWAG_IP` | the service address the access points send RADIUS to; on a pair the active node holds it |
| `NODE_LOOPBACK` | this node's own /32 (S2a source, Diameter identity); per node |
| `AAA_IP`, `AAA_PORT` | the 3GPP AAA (STa), port 3868 by default |
| `PGW_GTPC_IP`, `PGW_GTPU_IP` | the core's SMF/PGW (S2a) |
| `MCC`, `MNC` | home PLMN; the MNC length is explicit (`01` is two digits) |
| `DEFAULT_APN`, `S2A_SOURCE`, `STA_IDENTITY` | default APN, GTP source (`node` or `service`), Diameter identity (`node` or `shared`) |
| `ACCESS_MODE` | `auth_only` (default), `tunnel` or `vlan`: `access.default_mode`; an SSID or AP group of the live config can use another mode |
| `ACCESS_IF`, `ACCESS_VLAN` | vlan: the access point NIC and optional VLAN (a sub-interface is made). tunnel: `ACCESS_IF` is the bridge's name (default `br-agw`), no VLAN. auth_only: leave both out, there is no access interface |
| `ACCESS_GATEWAY_IP`, `ACCESS_NETMASK`, `ACCESS_DNS`, `DHCP_LEASE_SEC` | the virtual gateway and DHCP the phones get; gateway and netmask are required when the site has an access side (vlan, tunnel or an NIC given); `ACCESS_DNS` is optional, the fallback when the PGW returns no DNS servers (PCO) |
| `DHCP_INTERFACE_MTU`, `AUTH_ONLY_SESSION_TIMEOUT` | DHCP option 26 for the phones (576 to 9000); the seconds without accounting after which an auth_only session ends |
| `RADSEC_ENABLED`, `RADSEC_LISTEN`, `RADSEC_CERT`, `RADSEC_KEY`, `RADSEC_CLIENT_CA`, `RADSEC_REQUIRE_CLIENT_CERT` | RadSec (RADIUS over TLS, TCP 2083): on or off, the listener, the three files (always directly under `/etc/easyagw/radsec/`), and whether an AP client certificate is required |
| `TUNNEL_ENABLED`, `TUNNEL_LOCAL_IP`, `TUNNEL_ALLOWED_SOURCES` | the SoftGRE / EoGRE terminator (on by itself when `ACCESS_MODE=tunnel`), its endpoint /32 (default `TWAG_IP`) and the outer source networks a tunnel may be learned from (required) |
| `TUNNEL_IDLE_TIMEOUT`, `TUNNEL_INNER_VLAN`, `TUNNEL_GRE_KEY`, `TUNNEL_MTU`, `TUNNEL_MANAGE_BRIDGE`, `TUNNEL_PORT_ISOLATION`, `TUNNEL_REFLECT_KEEPALIVE` | the daemon's `tunnel.*` keys (defaults 300, 0, 0, 1462, yes, yes, yes) |
| `FIREWALL` | `yes` (default): the nftables table `easyagw_fw`, see Firewall |
| `WIFI_POOL` | the UE pool the PGW assigns from (never imported from OSPF) |
| `RADIUS_SECRET`, `AP_SUBNETS` | the shared RADIUS secret and the networks the APs send from |
| `GTP_TABLE`, `TRANSIT_TABLE` | policy routing tables (UE traffic via `gtp0`, service traffic via the transit gateway) |
| `NODE_NAME`, `TRANSIT_IF`, `TRANSIT_IP`, `TRANSIT_PREFIX`, `TRANSIT_GW`, `TRANSIT_MTU` | the host's name and its transit link; per node |
| `OSPF_AREA`, `OSPF_IMPORT_NETS`, `OSPF_DENY_NETS` | which /32s OSPF may install |
| `OSPF_AUTH_KEY`, `OSPF_HELLO`, `OSPF_DEAD`, `OSPF_COST` | OSPF on the transit link |
| `OSPF_BFD`, `OSPF_BFD_INTERVAL`, `OSPF_BFD_MULTIPLIER` | BFD on the transit link |
| `MGMT_IP` | the address the management API listens on (HTTPS 8443) |
| `NODE_ID`, `PEER_NODE_NAME`, `PEER_MGMT_IP`, `PEER_TRANSIT_IP`, `PEER_LOOPBACK` | pair mode (set on a pair node only) |

The daemon's own live keys (log level, per-AP RADIUS clients, the SSID table including each SSID's and AP group's `access_mode`, DHCP option 120) belong to the daemon's config API; a re-render of its config file keeps them. `access.default_mode`, `tunnel.allowed_source_subnets` and `tunnel.idle_timeout_seconds` are live in the daemon but have site keys here (`ACCESS_MODE`, `TUNNEL_ALLOWED_SOURCES`, `TUNNEL_IDLE_TIMEOUT`), so the site file wins and a change is applied by a daemon restart.

An auth_only site with no access NIC renders `access.dhcp`, the ARP proxy and forwarding switched off, with placeholder addressing the daemon needs only to validate. The exact site file for it is `deploy/site.env.example` as shipped.

### Tunnel mode: who makes the bridge

The bridge `ACCESS_IF` has exactly one owner. With `TUNNEL_MANAGE_BRIDGE=yes` (the default) the daemon creates it, gives it a fixed MAC and no address, and network.sh renders no access interface at all. With `no`, network.sh makes the bridge with networkd (no address, reverse-path filter off) and the daemon only adds the GRE ports to it. The tunnel endpoint is `TWAG_IP` by default, so on a pair the HA controller moves it with the service address; a second /32 (`TUNNEL_LOCAL_IP`) goes on the `twag0` dummy, is announced by OSPF like `TWAG_IP`, and is for a single node only. The kernel modules `ip_gre` and `bridge` are loaded at boot and by the unit.

### RadSec certificates

`RADSEC_ENABLED=yes` needs the server certificate and key and, unless `RADSEC_REQUIRE_CLIENT_CERT=no`, the CA that signed the access points' (or controller's) certificates, in `/etc/easyagw/radsec/`. install.sh makes a self-signed server certificate when none exists; the client CA cannot be made up, so `POST /settings/apply` is refused until it is in place. The management API manages the files like its own TLS certificate: stage, look at the fingerprint and expiry, activate.

| Call | Does |
| --- | --- |
| `GET /radsec` | the certificates in use (subject, SANs, expiry, days left, SHA-256 fingerprint), the staged ones, the file paths, whether RadSec is on |
| `POST /radsec/stage` | `{"server": {"source": "issue", "ips": [...], "dns_names": [...]}, "client_ca": "<PEM bundle>"}`: `issue` makes a self-signed server certificate with a new key (default names: `TWAG_IP` and the host name), `upload` takes `certificate` and `key`; `client_ca` uploads the CA bundle. One or both; the live files do not change |
| `DELETE /radsec/stage` | throw the staged files away |
| `POST /radsec/activate` | `{"server_fingerprint": "<the staged one>"}` (required when a server certificate is staged): writes the files (key 0640 root:easyagw, `.prev` copies kept) and restarts the daemon, which reads the certificates only at start, when RadSec is on (a job id is returned); `"no_restart": true` leaves it running |

### Firewall

With `FIREWALL=yes` network.sh renders `/etc/nftables.d/easyagw.nft` and the unit `easyagw-fw.service`: one table, `easyagw_fw`, with the policy `accept` so that SSH, the management API, OSPF and BFD are never closed. It opens these flows and drops the same flows from everywhere else, and nothing more:

- RADIUS UDP 1812 and 1813 from `AP_SUBNETS`;
- RadSec TCP (the `RADSEC_LISTEN` port, 2083) from `AP_SUBNETS`, when RadSec is on;
- GRE (IP protocol 47) and ICMP echo to the tunnel endpoint from `TUNNEL_ALLOWED_SOURCES`, when the tunnel terminator is on;
- CoA / Disconnect UDP 3799 outbound to the access points.

A host that runs a default-drop firewall of its own needs exactly these four rules; set `FIREWALL=no` and add them there.

### Network layout

Routed (L3): the transit NIC carries OSPF on a transit VLAN, and each service is a /32 announced from the host. `TWAG_IP` (the RADIUS address) sits on the dummy interface `twag0`; `NODE_LOOPBACK` (the S2a and STa identity of the node) on `dummy-node`. OSPF is restarted, never reloaded, when its configuration changes. Policy rules are bound to those service addresses as the source, so UE traffic is never caught: service traffic leaves through `TRANSIT_TABLE` (default via `TRANSIT_GW`), UE traffic goes to `gtp0` through `GTP_TABLE`. The access NIC has no address of its own; the daemon answers DHCP and ARP for `ACCESS_GATEWAY_IP`. Reverse-path filtering is off on the access interface only. The daemon runs as an unprivileged user with `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`.

A file the kit wrote and you edited by hand is kept: a re-render writes its version next to it as `<file>.new` and the API lists it (`GET /api/v1/files`).

### Management API

The full reference (every route with its permission, the owner claim flows, the typed configuration, the events feed, the Passpoint data and the metrics summary) is [docs/MGMT-API.md](docs/MGMT-API.md).

`https://<MGMT_IP>:8443/api/v1/`, bearer token (the owner token), errors as `application/problem+json` with `{title,status,code,detail}`. `GET /health` and the owner claim are open.

| Method and path | Purpose |
| --- | --- |
| `POST /owner/claim/hello`, `POST /owner/claim` | claim the node with the one-use code |
| `GET /owner`, `PUT /owner`, `POST /owner/rotate`, `POST /owner/release`, `GET /owner/nodes`, `POST /owner/pins/ack` | the owner record, token rotation, release, certificate pins |
| `GET /status`, `GET /version` | the node, kit revision, units, HA role, the daemon's status; `access` has the default mode, whether RadSec is on, `active_by_access_mode` and `tunnels` `{enabled, count}` |
| `GET /jobs`, `GET /jobs/{id}` | long operations run as serialised jobs |
| `GET /settings`, `PUT /settings` | the site keys with validation, hash and hand-edit detection |
| `POST /settings/apply`, `/settings/confirm`, `/settings/revert` | render and apply, with a confirm window for network changes |
| `POST /settings/kept/{path}` | adopt or discard a kept `<file>.new` |
| `GET /files`, `GET /files/{path}`, `PUT /files/{path}` | the managed files (secrets masked), hand edit of the daemon's config |
| `GET /services`, `POST /services/{name}/{start,stop,restart,reload}` | the kit's units |
| `GET /logs`, `GET /logs/stream` | the journal, tailed or followed |
| `POST /backups/full`, `GET /backups`, `GET /backups/{name}`, `DELETE /backups/{name}` | age-encrypted (passphrase) backup of config and state, downloaded or kept on the node (newest 10) |
| `POST /backups/inspect`, `POST /restore` | the mock restore (writes nothing, lists per file new/same/differs), and the restore (`apply=true` renders and restarts) |
| `GET /upgrade`, `POST /upgrade`, `POST /upgrade/rollback` | upgrade to a ref pinned by `expected_commit`; roll back to the kept previous build |
| `GET /tls`, `POST /tls/stage`, `DELETE /tls/stage`, `POST /tls/activate` | rotate the API's certificate with an acknowledged pin |
| `GET /metrics`, `GET /twag/metrics`, `GET /metrics/node` | the daemon's and the host's Prometheus metrics |
| `GET /metrics/summary` | the monitoring counters (attach, EAP by cause, STa and S2a latency and failures, gtp0, DHCP, auth cache, per-AP RADIUS, Disconnect/CoA results) as JSON |
| `GET /twag/status`, `/twag/sessions`, `/twag/tunnels`, `/twag/aps`, `/twag/events` | the daemon's views; `/twag/sessions` takes `imsi`, `msisdn`, `mac`, `apn`, `ap`, `state`, `ssid`, `access_mode` (`auth_only`, `tunnel`, `vlan`), `q`, `limit` and `offset`, and each session carries `dns` and `dns_source` (`pco` or `static`), `access_mode`, `msk_sent`, `accounting_active`, `last_accounting`; `/twag/tunnels` is `{enabled, count, tunnels[]}` with the counters and the sessions per tunnel |
| `GET /radsec`, `POST /radsec/stage`, `DELETE /radsec/stage`, `POST /radsec/activate` | the RadSec server certificate, key and client CA (see RadSec certificates) |
| `POST /twag/sessions/{imsi}/release`, `POST /twag/sessions/{mac}/disconnect`, `POST /twag/restart` | session control, daemon restart |
| `GET /twag/live`, `POST /twag/live/plan`, `PUT /twag/live` | the typed live configuration (SSID table, AP groups with masked secrets, DHCP option 120, log level, S2a echo timers, Passpoint data); a change is planned, then applied with its `plan_id` |
| `GET /twag/passpoint`, `PUT /twag/passpoint` | the data EasyManager's Passpoint profile generator uses (realm, PLMN with the MNC length, NAI realms with EAP-SIM/AKA/AKA' and credential types, roaming consortium, venue, domains, operator names, HESSID); not enforced by the gateway |
| `GET /twag/config`, `POST /twag/config/validate`, `POST /twag/config/review`, `PUT /twag/config` | the daemon's config; a change needs the `plan_id` of its review |
| `GET /ha`, `GET /ha/health`, `POST /ha/role` | HA state, health for the controller, role |

### HA pair

Set `NODE_ID` (and the peer keys) on both nodes. In pair mode `twag0` carries no address at boot and the daemon starts as standby. The pair controller (EasyCore-HA, a `twag` package) decides the active node: on promotion it adds `TWAG_IP` to `twag0`, writes `active` to the role file (or `POST /api/v1/ha/role`) and lowers the OSPF cost; on demotion it does the reverse. Each node keeps its own `NODE_LOOPBACK`, so the SMF and the AAA see two peers.

## Status

The upstream project is under active development and lab validation; EasyAGW inherits that status. Pull requests are not sent upstream from this fork.

## Notes

- `wifi_mode: native_ims` is experimental and for lab clients: phones have no WLCP, so they will not use it. The product path is `internet_via_epdg` (internet over Wi-Fi, VoWiFi through the ePDG).
- Set `twag.mcc` and `twag.mnc` explicitly (the MNC length cannot be read from the realm).
- The PGW can tear a session down with a Delete Bearer Request; the gateway answers it, releases the session and disconnects the client at the AP. Dedicated bearers (Create/Update Bearer Request) are rejected.
