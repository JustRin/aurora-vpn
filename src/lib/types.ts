/** Mirrors the serde representations in `src-tauri/src`. Keep them in sync. */

export type Protocol =
  | "vless"
  | "vmess"
  | "trojan"
  | "shadowsocks"
  | "hysteria2"
  | "tuic"
  /** Cloudflare WARP and plain WireGuard. Rendered as a sing-box *endpoint*
   *  rather than an outbound; everything else treats it like any other node. */
  | "wireguard"
  /** WireGuard with DPI-evasion obfuscation (`awg`). Needs the sing-box-lx
   *  core; on any other one the node is skipped at connect. */
  | "amneziawg"
  /** CONNECT-IP over HTTP/3 or HTTP/2 (RFC 9484). Dialled by Xray only. */
  | "masque"
  | "veil";

/** AmneziaWG obfuscation, verbatim from the server's `.conf`. */
export interface AwgParams {
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  s3: number;
  s4: number;
  /** One number or a `low-high` range; empty is WireGuard's own 1–4. */
  h1: string;
  h2: string;
  h3: string;
  h4: string;
  i1: string;
  i2: string;
  i3: string;
  i4: string;
  i5: string;
  /** AmneziaWG 3.x. */
  headerProtectionKey: string;
  contentPaddingAddition: string;
  rekeyAfterTime: string;
  rekeyTimeout: string;
  rejectAfterTime: string;
  keepaliveTimeout: string;
  maxHandshakeAttempts: string;
  randomTrailers: boolean;
  disableCookies: boolean;
  keepaliveRange: string;
}

export type Network = "tcp" | "ws" | "grpc" | "http" | "httpupgrade";
export type Security = "none" | "tls" | "reality";

export interface ServerNode {
  id: string;
  name: string;
  protocol: Protocol;
  address: string;
  port: number;
  uuid: string;
  password: string;
  method: string;
  alterId: number;
  vmessSecurity: string;
  network: Network;
  path: string;
  host: string;
  serviceName: string;
  security: Security;
  sni: string;
  alpn: string[];
  fingerprint: string;
  publicKey: string;
  shortId: string;
  allowInsecure: boolean;
  flow: string;
  mux: boolean;
  /** hysteria2: QUIC-обфускация («salamander») и её пароль; пусто — без неё. */
  obfs: string;
  obfsPassword: string;
  /** hysteria2: диапазоны прыжковых портов в форме sing-box («20000:50000»). */
  hopPorts: string[];
  /** wireguard: наш секретный ключ; у WARP приходит из аккаунта Cloudflare. */
  privateKey: string;
  peerPublicKey: string;
  /** Адреса виртуального интерфейса, голые: длина префикса подразумевается. */
  localV4: string;
  localV6: string;
  /** WARP помечает пакеты тремя байтами из `client_id`; обычный пир — пустой. */
  reserved: number[];
  mtu: number;
  /** Секунды между keepalive; 0 — без них. */
  keepalive: number;
  /** wireguard/amneziawg: необязательный общий с сервером ключ. */
  preSharedKey: string;
  /** amneziawg: обфускация; у прочих узлов поля нет вовсе. */
  awg?: AwgParams;
  /** masque: пользователь Basic-авторизации — email клиента в 3x-ui. Версию
   *  HTTP выбирает `alpn`: HTTP/2 только при `h2` без `h3`. */
  username: string;
  subscriptionId: string | null;
  rawLink: string;
}

export type TunnelMode = "tun" | "systemProxy";
export type TunStack = "mixed" | "system" | "gvisor";
export type CoreEngine = "sing-box" | "aura";

// The shipped languages live next to the dictionaries; re-exported here so the
// settings shape below still reads as one piece. `import type` is erased, so
// this does not pull i18n (and the store behind it) into a runtime cycle.
import type { LangChoice } from "./i18n";
export type { LangChoice };

export interface Settings {
  /** `system` follows the OS locale; mirrored to Rust for the tray menu. */
  language: LangChoice;
  tunnelMode: TunnelMode;
  coreEngine: CoreEngine;
  mixedPort: number;
  clashPort: number;
  allowLan: boolean;
  tunStack: TunStack;
  tunMtu: number;
  strictRoute: boolean;
  ipv6: boolean;
  logLevel: string;
  dnsRemote: string;
  dnsDirect: string;
  dnsStrategy: string;
  fakeIp: boolean;
  /** «Дополнительная защита через WARP»: трафик, ушедший в выбранный сервер,
   *  заворачивается ещё и в бесплатный WireGuard-туннель Cloudflare. */
  warpOverProxy: boolean;
  autoConnect: boolean;
  startMinimized: boolean;
  launchAtLogin: boolean;
  closeToTray: boolean;
  notifications: boolean;
  theme: ThemeChoice;
  /** Resolved palette details, mirrored so Rust can paint the window before the
   *  WebView loads. Written by the frontend whenever the theme changes. */
  themeDark: boolean;
  themeBackground: string;
  latencyUrl: string;
  /** Who picks the server; strategies are described in core/balancer.rs. */
  balancer: Balancer;
  /** Minutes between full sweeps of every server. */
  balancerIntervalMin: number;
  /** `fastest` only: another server must beat the current one by this much. */
  balancerToleranceMs: number;
  subAutoUpdateMin: number;
  /** Days to keep statistics history on disk (`0` = current session in memory only). */
  statsRetentionDays: number;
}

/** `manual` — the pinned server; the rest let the app switch on its own. */
export type Balancer = "manual" | "failover" | "fastest" | "rotate";

export type ThemeChoice =
  | "system"
  | "dark"
  | "light"
  | "midnight"
  | "crimson"
  | "emerald"
  | "swamp";

/**
 * `normal` is a registry Run entry; `elevated` is a scheduled task, the only
 * mechanism Windows allows to start a program with administrator rights at
 * logon without a UAC prompt.
 */
export type AutostartMode = "off" | "normal" | "elevated";

export type SplitMode = "off" | "include" | "exclude";

export interface AppRule {
  id: string;
  name: string;
  path: string;
  enabled: boolean;
}

export interface SplitConfig {
  mode: SplitMode;
  apps: AppRule[];
  directDomains: string[];
  directIps: string[];
  proxyDomains: string[];
  proxyIps: string[];
  blockDomains: string[];
  bypassPrivate: boolean;
  bypassRu: boolean;
  bypassCn: boolean;
  blockAds: boolean;
  /** Android: российские приложения целиком мимо туннеля. */
  ruAppsDirect: boolean;
}

export interface Subscription {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  lastUpdated: string;
  nodeCount: number;
  lastError: string;

  /** Plan status from the panel's `subscription-userinfo` header. */
  upload: number;
  download: number;
  /** Bytes allowed; 0 means unlimited. */
  total: number;
  /** Unix seconds; 0 means the plan never expires. */
  expire: number;
  updateIntervalHours: number;
  /** False when the provider has never reported a quota. */
  hasUsage: boolean;
  /** Пул FREE: публичные серверы из открытых списков, обновляется ежечасно. */
  free: boolean;
}

export type ConnState = "disconnected" | "connecting" | "connected" | "error";
export type ClashMode = "Rule" | "Global" | "Direct";

export interface Status {
  state: ConnState;
  message: string;
  sinceMs: number | null;
  coreVersion: string;
  mode: ClashMode;
  tunnelMode: TunnelMode;
  /** The server the user picked; with a balancer, the primary. */
  activeId: string;
  /** The node traffic goes through right now; empty while disconnected. */
  routedId: string;
  /** The link through the current server, on top of "the tunnel is up". */
  link: Link;
  elevated: boolean;
  systemProxy: boolean;
}

/**
 * What the app knows about the server carrying traffic: `connecting` — the
 * tunnel just came up and the first check is pending; `switching` — the server
 * changed and the new one is unchecked; `up` — the last check passed; `down` —
 * two misses in a row, no traffic flows.
 */
export type Link = "connecting" | "switching" | "up" | "down";

/** The node worth showing: the routed one while connected, else the pick. */
export function shownServerId(status: Status): string {
  return status.state === "connected" && status.routedId
    ? status.routedId
    : status.activeId;
}

export interface Traffic {
  upload: number;
  download: number;
  upSpeed: number;
  downSpeed: number;
  connections: number;
}

export interface LogLine {
  seq: number;
  level: string;
  text: string;
}

export interface RunningApp {
  name: string;
  path: string;
  instances: number;
  system: boolean;
}

/** One row of the in-app resource monitor: a group of related processes. */
export interface ResourceGroup {
  id: "app" | "ui" | "core" | "xray";
  processes: number;
  /** Resident memory, bytes. */
  memory: number;
  /** Share of the whole machine's CPU, percent. */
  cpu: number;
}

export type LatencyMap = Record<string, number | null>;

/** Страна сервера из офлайн-базы DB-IP. */
export interface Country {
  /** Двухбуквенный код ISO 3166-1 alpha-2 в верхнем регистре: «NL». */
  code: string;
  ru: string;
  en: string;
}

/** Адрес узла (`node.address`) → страна. */
export type CountryMap = Record<string, Country>;

export interface Snapshot {
  settings: Settings;
  nodes: ServerNode[];
  subscriptions: Subscription[];
  split: SplitConfig;
  status: Status;
  traffic: Traffic;
  latency: LatencyMap;
  countries: CountryMap;
  activeId: string;
  coreVersion: string;
  autostart: AutostartMode;
  /** The terminal command that starts the app as root, where the app cannot
   * elevate itself (Linux, macOS); `null` on Windows and Android. */
  rootCommand: string | null;
}

export interface ImportReport {
  added: number;
  skipped: number;
  /** `[source line, reason]` for links that could not be imported. */
  errors: [string, string][];
}

/** Sentinel the backend returns when TUN mode is requested without elevation. */
export const ELEVATION_REQUIRED = "ELEVATION_REQUIRED";

/** The Cloudflare account behind both the WARP layer and the WARP node. */
export interface WarpInfo {
  registered: boolean;
  /** `free`, или `limited`/`unlimited` с лицензией WARP+. */
  accountType: string;
  license: string;
  created: string;
  /** Есть ли в списке серверов узел, работающий на этом аккаунте. */
  hasNode: boolean;
}

/** A published release the running build can be upgraded to. */
export interface UpdateInfo {
  version: string;
  url: string;
  notes: string;
}

/** Download ticks for an in-flight update install; `total` is `null` when the
 * server sent no Content-Length. */
export interface UpdateProgress {
  downloaded: number;
  total: number | null;
}

// ----------------------------------------------------------------- statistics

export type StatsRange = "session" | "hour1" | "hours24" | "days7" | "days30" | "custom";

export interface StatsQuery {
  range: StatsRange;
  customFromMs?: number | null;
  customToMs?: number | null;
  serverId?: string | null;
  appKey?: string | null;
  pinnedIndex?: number | null;
  maxPoints?: number | null;
}

export interface StorageInfo {
  bytesOnDisk: number;
  daysStored: number;
  retentionDays: number;
}

export interface PointAppSummary {
  key: string;
  name: string;
  path: string;
  bytes: number;
  downBytes: number;
  upBytes: number;
}

export interface ChartPoint {
  tsMs: number;
  endMs: number;
  durS: number;
  downBps: number;
  upBps: number;
  proxyDownBps: number;
  proxyUpBps: number;
  appDownBps: number;
  appUpBps: number;
  downBytes: number;
  upBytes: number;
  latencyMs: number | null;
  lossPct: number;
  packetsLost: number;
  errors: number;
  connections: number;
  serverId: string;
  serverName: string;
  serverProto: string;
  topApps: PointAppSummary[];
}

export interface AppStats {
  key: string;
  name: string;
  path: string;
  downBytes: number;
  upBytes: number;
  totalBytes: number;
  proxyBytes: number;
  directBytes: number;
  peakBps: number;
  sharePct: number;
  vpnPct: number;
  activeConns: number;
  totalConns: number;
  errors: number;
}

export interface ServerStats {
  serverId: string;
  serverName: string;
  serverProto: string;
  durationS: number;
  downBytes: number;
  upBytes: number;
  totalBytes: number;
  avgDownBps: number;
  peakDownBps: number;
  avgUpBps: number;
  peakUpBps: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
  jitterMs: number | null;
  lossPct: number;
  packetsLost: number;
  retransEvents: number;
  dialFails: number;
  relayErrors: number;
  probeFails: number;
  probeTotal: number;
  health: "good" | "warn" | "bad" | string;
}

export interface SessionRecord {
  id: string;
  startedMs: number;
  endedMs: number;
  active: boolean;
  durationS: number;
  primaryServerId: string;
  primaryServerName: string;
  serverCount: number;
  downBytes: number;
  upBytes: number;
  peakDownBps: number;
  avgLatencyMs: number | null;
  lossPct: number;
  packetsLost: number;
  errors: number;
}

export interface StatsSummary {
  downBytes: number;
  upBytes: number;
  totalBytes: number;
  proxyBytes: number;
  directBytes: number;
  avgDownBps: number;
  peakDownBps: number;
  avgUpBps: number;
  peakUpBps: number;
  avgLatencyMs: number | null;
  minLatencyMs: number | null;
  maxLatencyMs: number | null;
  jitterMs: number | null;
  lossPct: number;
  packetsLost: number;
  retransEvents: number;
  tunDrops: number;
  udpDrops: number;
  dialFails: number;
  relayErrors: number;
  probeFails: number;
  probeTotal: number;
  durationS: number;
  hasData: boolean;
  fromMs: number;
  toMs: number;
}

export interface StatsReport {
  summary: StatsSummary;
  points: ChartPoint[];
  apps: AppStats[];
  pinnedPoint: ChartPoint | null;
  pinnedApps: AppStats[];
  servers: ServerStats[];
  sessions: SessionRecord[];
  storage: StorageInfo;
}
