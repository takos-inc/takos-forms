/**
 * Strict Pure Web-Standard SSRF protection & webhook delivery for Takos Forms:
 * - HTTPS ONLY (rejects http:, file:, ftp:, data:, etc.)
 * - Rejects credentials, non-443 ports, dotless hostnames, trailing dots,
 *   reserved/internal/metadata hostnames, and ALL non-global IPv4/IPv6 literals
 *   (loopback, RFC1918, CGNAT, link-local, AWS/GCP/Cloudflare metadata, ULA,
 *   multicast, IPv4-mapped/compatible IPv6, NAT64, 6to4, Teredo, documentation,
 *   reserved, and unparseable IPv6).
 * - Disables automatic redirects (`redirect: "manual"`) — treats any 3xx as blocked.
 * - Enforces a strict 5-second timeout and cancels the remote response body.
 */

import type { FetchLike } from "./types";

const BLOCKED_EXACT_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
]);

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".lan",
  ".home.arpa",
  ".arpa",
  ".test",
  ".invalid",
  ".example",
  ".corp",
  ".intranet",
] as const;

const ASCII_CONTROL_OR_SPACE = /[\x00-\x1f\x7f\s]/u;

function parseDottedIPv4(host: string): [number, number, number, number] | null {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(host)) return null;
  const parts = host.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return [parts[0]!, parts[1]!, parts[2]!, parts[3]!];
}

function isNonGlobalIPv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Alibaba metadata
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255
  return false;
}

function expandIPv6(rawHost: string): number[] | null {
  let s = rawHost.toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  // Reject zone identifiers (e.g., fe80::1%eth0) as non-global/local
  if (s.includes("%") || s.length === 0) return null;

  if (s.includes(".")) {
    const match = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/u.exec(s);
    if (!match) return null;
    const v4 = parseDottedIPv4(match[2]!);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${match[1]}${hi}:${lo}`;
  }

  const dbl = s.indexOf("::");
  if (dbl !== s.lastIndexOf("::")) return null;

  const parseGroups = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const grp of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/u.test(grp)) return null;
      out.push(Number.parseInt(grp, 16));
    }
    return out;
  };

  let groups: number[];
  if (dbl !== -1) {
    const head = parseGroups(s.slice(0, dbl));
    const tail = parseGroups(s.slice(dbl + 2));
    if (!head || !tail) return null;
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    const all = parseGroups(s);
    if (!all) return null;
    groups = all;
  }
  return groups.length === 8 ? groups : null;
}

function embeddedV4NonGlobal(hi: number, lo: number): boolean {
  return isNonGlobalIPv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
}

export function isNonGlobalIPv6(rawHost: string): boolean {
  const g = expandIPv6(rawHost);
  if (!g) return true; // fail closed on unparseable IPv6
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const zeroHigh5 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // Unspecified :: and loopback ::1
  if (zeroHigh5 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true;
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-translated ::ffff:0:a.b.c.d
  if (zeroHigh5 && g5 === 0xffff) return embeddedV4NonGlobal(g6, g7);
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return embeddedV4NonGlobal(g6, g7);
  }
  // IPv4-compatible ::a.b.c.d
  if (zeroHigh5 && g5 === 0) return embeddedV4NonGlobal(g6, g7);
  // Discard prefix 100::/64
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return embeddedV4NonGlobal(g6, g7);
  }
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
  // Teredo 2001:0000::/32
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // Benchmarking 2001:2::/48
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true;
  // ORCHIDv2 2001:20::/28
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0020) return true;
  // Documentation 2001:db8::/32
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // 6to4 2002::/16 (check embedded IPv4; also block 6to4 private targets)
  if (g0 === 0x2002) return embeddedV4NonGlobal(g1, g2);
  // Unique Local Addresses fc00::/7 (includes fd00:ec2::254 AWS IMDSv2)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // Deprecated site-local fec0::/10
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((g0 & 0xff00) === 0xff00) return true;
  // Only allow global unicast 2000::/3 (fail closed on all other IANA reserved ranges)
  if ((g0 & 0xe000) !== 0x2000) return true;
  return false;
}

export type WebhookUrlValidationResult =
  | { readonly ok: true; readonly url: string }
  | { readonly ok: false; readonly reason: string };

/**
 * Strictly validates an outbound webhook URL against SSRF rules.
 */
export function validateWebhookUrl(raw: string): WebhookUrlValidationResult {
  if (typeof raw !== "string") {
    return { ok: false, reason: "Webhook URL must be a string" };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || ASCII_CONTROL_OR_SPACE.test(trimmed)) {
    return { ok: false, reason: "Webhook URL must be a clean non-empty URL <= 2048 characters" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Webhook URL is not a valid URL" };
  }
  if (parsed.href.length > 2048) {
    return {
      ok: false,
      reason: "Canonical serialized webhook URL exceeds 2048 characters",
    };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Webhook URL must use https://" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "Webhook URL must not include embedded credentials" };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, reason: "Webhook URL must use standard HTTPS port 443" };
  }
  if (parsed.hash !== "") {
    return { ok: false, reason: "Webhook URL must not include a fragment" };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { ok: false, reason: "Webhook URL is missing a hostname" };
  }
  if (host.endsWith(".")) {
    return { ok: false, reason: "Webhook hostname must not end with a trailing dot" };
  }
  if (BLOCKED_EXACT_HOSTS.has(host)) {
    return { ok: false, reason: `Webhook hostname "${host}" is forbidden` };
  }
  if (BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    return { ok: false, reason: `Webhook hostname "${host}" uses a forbidden internal suffix` };
  }

  // IPv6 literal
  if (host.startsWith("[") || host.includes(":")) {
    if (isNonGlobalIPv6(host)) {
      return { ok: false, reason: "Webhook URL cannot target non-global or private IPv6 addresses" };
    }
    return { ok: true, url: parsed.href };
  }

  // IPv4 literal (WHATWG URL already normalizes octal/hex/decimal IPv4 to dotted quad)
  const v4 = parseDottedIPv4(host);
  if (v4) {
    if (isNonGlobalIPv4(v4)) {
      return { ok: false, reason: "Webhook URL cannot target private, loopback, or reserved IPv4 addresses" };
    }
    return { ok: true, url: parsed.href };
  }

  // Reject purely numeric single-label hosts or dotless hostnames
  if (!host.includes(".") || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/u.test(host)) {
    return { ok: false, reason: "Webhook URL must specify a valid public hostname" };
  }

  // Reject numeric TLD (catches weird IPv4 shorthand bypasses)
  const tld = host.slice(host.lastIndexOf(".") + 1);
  if (/^\d+$/u.test(tld)) {
    return { ok: false, reason: "Webhook hostname cannot end with a numeric label" };
  }

  return { ok: true, url: parsed.href };
}

export interface WebhookDeliveryResult {
  readonly status: "delivered" | "failed" | "blocked";
  readonly httpStatus: number | null;
}

/**
 * Delivers a JSON submission event to a validated HTTPS webhook URL with:
 * - Pre-flight SSRF validation
 * - `redirect: "manual"` (never follows redirects to private hosts)
 * - Strict 5,000 ms timeout via AbortController
 * - Response body immediately cancelled (never read/reflected)
 */
export async function deliverWebhook(
  webhookUrl: string,
  payload: Record<string, unknown>,
  options: { readonly fetchFn?: FetchLike; readonly timeoutMs?: number } = {},
): Promise<WebhookDeliveryResult> {
  const checked = validateWebhookUrl(webhookUrl);
  if (!checked.ok) {
    return { status: "blocked", httpStatus: null };
  }

  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchFn(checked.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "TakosForms/0.1",
      },
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: controller.signal,
    });
    await res.body?.cancel().catch(() => {});

    // Explicitly block redirects (prevent SSRF redirect chaining to private IPs)
    if (res.status >= 300 && res.status < 400) {
      return { status: "blocked", httpStatus: res.status };
    }
    if (res.status >= 200 && res.status < 300) {
      return { status: "delivered", httpStatus: res.status };
    }
    return { status: "failed", httpStatus: res.status };
  } catch {
    return { status: "failed", httpStatus: null };
  } finally {
    clearTimeout(timer);
  }
}
