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
| `ssids` | SSID policy: Called-Station-Id SSID to APN/DNN, Wi-Fi Mode, optional VLAN |
| `admin` | admin API and `/metrics` listener, bearer token file |
| `ha` | node identity (GTP source, Origin-Host) and the role file |

Keys are either live (applied by `SIGHUP` or the API) or site keys (need a restart). The API reports which, in the `restart_required` list of a config apply result.

### Wi-Fi Mode

Each SSID has a mode:

- `internet_via_epdg`: the UE gets internet on the Wi-Fi pool APN; VoWiFi stays on the ePDG.
- `native_ims`: the UE attaches to the IMS APN over S2a; the Create Session Request carries a PCO asking for P-CSCF and DNS addresses, and the P-CSCF list returned by the PGW is stored on the session. Optionally the P-CSCF is also delivered by DHCP option 120.

## Admin API and metrics

Loopback by default (`127.0.0.1:8085`), bearer token read from a file. `GET /api/v1/status`, `/sessions`, `/aps`, `/events`, `/health`, `GET|PUT /api/v1/config`, `POST /api/v1/config/validate`, `GET /api/v1/ha`, `POST /api/v1/ha/role`, `POST /api/v1/sessions/{imsi}/release`, `POST /api/v1/sessions/{mac}/disconnect`, and Prometheus `GET /metrics`. All keys, which are live (SIGHUP or API) and which need a restart are documented in `examples/easyagw.yaml`.

## High availability

Run one node active and one standby. The role comes from a role file (`active` or `standby`); the standby binds no RADIUS or DHCP listeners and the node promotes by rewriting the file (or `POST /api/v1/ha/role`). Each node uses its own GTP source address and its own Diameter Origin-Host so the SMF and AAA see two peers.

## Status

The upstream project is under active development and lab validation; EasyAGW inherits that status. Pull requests are not sent upstream from this fork.

## Notes

- `wifi_mode: native_ims` is experimental and for lab clients: phones have no WLCP, so they will not use it. The product path is `internet_via_epdg` (internet over Wi-Fi, VoWiFi through the ePDG).
- Set `twag.mcc` and `twag.mnc` explicitly (the MNC length cannot be read from the realm).
- The PGW can tear a session down with a Delete Bearer Request; the gateway answers it, releases the session and disconnects the client at the AP. Dedicated bearers (Create/Update Bearer Request) are rejected.
