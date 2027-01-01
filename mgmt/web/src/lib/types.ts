// Shapes of mgmt/internal/mgmt (and of the daemon's admin API it forwards).

export interface Unit { name: string; active: string; sub: string; enabled: string; pid: number; since?: string }

export interface Status {
  node: { letter?: string; name?: string; management?: string; installed: boolean }
  kit: Kit
  api: string
  version?: string
  paired: boolean
  role?: string
  units: Unit[]
  owner: { manager_name?: string; manager_url?: string; claimed_at?: string }
  floating: { address?: string; interface: string; present: boolean; error?: string }
  access: { default_mode: string; radsec: boolean; active_by_access_mode?: Record<string, number>; tunnels?: { enabled: boolean; count: number } }
  twag?: Record<string, unknown>
  twag_error?: string
  pending?: Pending | null
}

export interface Kit { path: string; commit?: string; describe?: string; dirty?: boolean; installed?: Record<string, string> | null; previous?: Record<string, string> | null }

export interface Pending { deadline: string; seconds_left: number }

export interface Job { id: string; kind: string; title: string; state: 'queued' | 'running' | 'done' | 'failed'; created: string; started?: string; ended?: string; error?: string; result?: Record<string, unknown>; log: string[] }

export interface Field { key: string; group: string; kind: string; label: string; help: string; required: boolean; per_node: boolean; network: boolean; secret: boolean; enum?: string[]; default?: string }

export interface Settings { fields: Field[]; values: Record<string, string>; hash: string; hand_edited: string[] | null; validation: string[] | null; pending_confirm: Pending | null; kept_new_files: string[] | null; applied_differs: boolean }

export interface FileInfo { path: string; kind: string; language: string; exists: boolean; size: number; mode?: string; sha256: string; tracked: boolean; state: string; new_pending: boolean; new_sha256?: string; writable: boolean; applies?: string }
export interface FileContent extends FileInfo { content: string; base?: string; new?: string }

// --- the daemon
export interface Session { id: string; imsi?: string; msisdn?: string; mac?: string; ip?: string; state: string; ssid?: string; access_mode: string; ap?: string; nas_ip?: string; apn?: string; age_seconds: number; bytes_in?: number; bytes_out?: number }
export interface Sessions { count: number; total: number; offset: number; sessions: Session[] }
export interface AP { source_ip: string; name?: string; nas_ip?: string; nas_identifier?: string; ssid?: string; last_seen: string; auth_requests: number; accounting_requests: number; auth_ok: number; auth_fail: number; sessions: number }
export interface Tunnel { ap_address: string; interface: string; last_seen: string; idle_seconds: number; rx_bytes: number; tx_bytes: number; sessions: number }
export interface GwEvent { seq: number; at: string; type: string; result?: string; imsi?: string; mac?: string; ssid?: string; ap?: string; [k: string]: unknown }

// --- typed live configuration
export interface LiveSSID { ssid: string; apn: string; wifi_mode?: string; vlan_id: number; access_mode?: string; ambr_uplink_kbps: number; ambr_downlink_kbps: number }
export interface LiveAP { name: string; source: string; secret?: string; secret_set?: boolean; access_mode?: string }
export interface Echo { enabled?: boolean; interval_seconds?: number; timeout_seconds?: number; max_failures?: number }
export interface LiveDoc {
  ssids: LiveSSID[]
  ap_groups: LiveAP[]
  dhcp: { pcscf_option_120: boolean }
  logging: { level: string }
  timers: { note?: string; s2a: { control_echo: Echo; user_echo: Echo } }
  passpoint: Record<string, unknown>
}
export interface Live { doc: LiveDoc; site: { key: string; value: unknown; setting: string; note: string }[]; editable: string[]; hash: string; restart_required: string[] | null }
export interface Plan { valid: boolean; error?: string; errors?: unknown; diff?: string; changed?: boolean; live?: string[]; restart_required?: string[]; plan_id?: string; secrets_changed?: boolean; restart_job_id?: string }

// --- backups, upgrade, certificates
export interface StoredBackup { name: string; bytes: number; created: string }
export interface MockRestore { valid: boolean; restorable: boolean; created: string; node: string; files: { path: string; bytes: number; status: string; restorable: boolean }[] }
export interface UpgradeState { installed: Record<string, string> | null; previous: Record<string, string> | null; kit: Kit; rollback_possible: boolean }
export interface TLSView {
  certificate: { subject: string; dns_names: string[]; ips: string[]; not_after: string; fingerprint: string; spki: string }
  staged?: { source: string; fingerprint: string; spki: string; not_after: string; key_changed: boolean; acks: Record<string, string> }
}
export interface RadsecCert { subject: string; issuer: string; not_after: string; days_left: number; fingerprint: string; self_signed: boolean }
export interface Radsec {
  enabled: boolean; listen: string; require_client_cert: boolean
  server: { path: string; present: boolean; certificate?: RadsecCert; error?: string }
  client_ca: { path: string; present: boolean; certificates: RadsecCert[]; error?: string }
  staged: { server?: RadsecCert; client_ca?: RadsecCert[]; warnings: string[] } | null
}

export interface Me { username: string; role: 'admin' | 'operator' | 'viewer' | string; via: 'owner' | 'session'; must_change?: boolean }
export interface Owner { owned: boolean; manager_name?: string; manager_url?: string; version?: string; claimed_at?: string; updated_at?: string; token_prefix?: string; account?: string; caller_addresses?: string[]; nodes?: { letter?: string; name?: string; url?: string; fingerprint?: string }[]; code?: { state: string; expires_in_s: number } }

// --- HA
export interface HAStatus {
  paired: boolean
  stale?: boolean
  role?: string
  status?: { role: string; eligible: boolean; not_eligible: string; peer: { role: string; management: string; eligible: boolean } }
  peer?: { name: string; management: string; loopback: string }
  error?: string
}
export interface HASession { phase: 'checked' | 'running' | 'failed' | 'done'; stage: string; peer_address: string; checks: { name: string; ok: boolean; warning: boolean; detail: string }[]; error: string }
export interface HAOffer { id: string; state: string; code?: string; fingerprint: string; expires: string }
export interface Progress { kind: string; state: 'idle' | 'running' | 'failed' | 'done'; title?: string; steps: { name: string; state: string; notes?: string[] }[]; error?: string }
