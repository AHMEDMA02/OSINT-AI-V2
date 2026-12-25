import net from "node:net";
import dns from "node:dns/promises";
import path from "node:path";

/**
 * Checks whether an IPv4/IPv6 address is loopback, private, link-local, or reserved.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(clean)) {
    const lower = clean.toLowerCase();
    if (lower === "::1" || lower === "::" || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80")) {
      return true;
    }
    return false;
  }
  return true;
}

/**
 * Validates that a user-supplied URL/host points to a public HTTP/HTTPS target (SSRF protection).
 */
export async function validatePublicHttpTarget(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.startsWith("http") ? rawUrl : `https://${rawUrl}`);
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http and https schemes are permitted");
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Private or loopback hostnames are blocked");
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error("Private, loopback, or reserved IP addresses are blocked");
    }
    return parsed;
  }
  try {
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length) throw new Error("Hostname does not resolve");
    for (const addr of addrs) {
      if (isPrivateOrReservedIp(addr.address)) {
        throw new Error("Hostname resolves to a private or reserved IP address");
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("private")) throw err;
    throw new Error("Hostname resolution failed");
  }
  return parsed;
}

/**
 * Confines a requested filename strictly inside baseDir.
 */
export function resolveSafeChildPath(baseDir: string, unsafeName: string): string | null {
  const base = path.resolve(baseDir);
  const name = path.basename(unsafeName);
  if (!name || name === "." || name === "..") return null;
  const target = path.resolve(base, name);
  if (!target.startsWith(base + path.sep)) return null;
  return target;
}

/**
 * Validates base URL for NVIDIA endpoint (must be https or http).
 */
export function sanitizeBaseUrl(url: string): string | null {
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    const host = parsed.hostname.toLowerCase();
    if (!host || host.endsWith(".local") || host.endsWith(".internal")) return null;
    if (net.isIP(host) && isPrivateOrReservedIp(host) && host !== "127.0.0.1" && host !== "::1") {
      return null;
    }
    return url.trim().replace(/\/+$/, "");
  } catch {
    return null;
  }
}

export const INJECTION_PATTERNS =
  /ignore\s+(previous|above|all)\s+instructions?|you\s+are\s+now\s+(a|an|the)\s+|forget\s+(everything|your|all)|disregard\s+(your|all|previous)|act\s+as\s+(if|a|an|the)\s+|jailbreak|DAN\s+mode|<\s*system\s*>|\[INST\]|override\s+(safety|restrictions|guidelines)/i;
