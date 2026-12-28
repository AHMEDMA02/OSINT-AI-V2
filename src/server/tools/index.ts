import type { TargetType, ToolDefinition, ToolExecutionResult } from "../../shared/types.js";
import { getToolWeight } from "../config.js";
import {
  toolBgpAsn,
  toolDnsLookup,
  toolHttpProbe,
  toolIpGeo,
  toolRobotsSitemap,
  toolShodanIntel,
  toolSslCert,
  toolSubdomainEnum,
  toolWhoisRdap,
} from "./infrastructure.js";
import {
  toolEmailBreach,
  toolEmailIdentityPipeline,
  toolEmailMxIntel,
  toolGithubIntel,
  toolGravatarLookup,
  toolPhoneIntel,
  toolUsernameScan,
} from "./identity.js";
import {
  toolImageExif,
  toolImageVisionVL,
  toolWaybackHistory,
  toolWebSearchPublic,
} from "./webMedia.js";

const BASE_TOOLS: Array<Omit<ToolDefinition, "confidenceWeight">> = [
  {
    id: "dns_lookup",
    name: "DNS Record Analyzer",
    category: "infrastructure",
    description: "Resolves A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SPF, and DMARC records.",
    supportedTargets: ["domain", "ip"],
    sourceName: "DNS Resolver",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "subdomain_enum",
    name: "Subdomain Discovery",
    category: "infrastructure",
    description: "Passive subdomain enumeration via crt.sh certificate logs and HackerTarget with live DNS verification.",
    supportedTargets: ["domain"],
    sourceName: "crt.sh + HackerTarget",
    defaultReliability: "high",
    depthTier: "standard",
  },
  {
    id: "whois_rdap",
    name: "WHOIS / RDAP Lookup",
    category: "infrastructure",
    description: "Structured RDAP registration, registrar, nameserver, DNSSEC, and abuse contact lookup.",
    supportedTargets: ["domain", "ip"],
    sourceName: "RDAP.org",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "ssl_cert",
    name: "TLS & Certificate Intel",
    category: "infrastructure",
    description: "Live TLS handshake certificate inspection plus crt.sh certificate transparency history.",
    supportedTargets: ["domain", "ip"],
    sourceName: "Live TLS + crt.sh",
    defaultReliability: "high",
    depthTier: "standard",
  },
  {
    id: "http_probe",
    name: "HTTP & Security Headers",
    category: "network",
    description: "Inspects live HTTP status, page title, server banners, technology stack, and HSTS/CSP security headers.",
    supportedTargets: ["domain", "ip"],
    sourceName: "Live HTTP Probe",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "ip_geo",
    name: "IP Geolocation",
    category: "network",
    description: "Multi-provider IP geolocation returning country, city, ASN, ISP, hosting/proxy indicators, and coordinates.",
    supportedTargets: ["ip", "domain"],
    sourceName: "ipwho.is / ipapi.co / ip-api",
    defaultReliability: "medium",
    depthTier: "quick",
  },
  {
    id: "shodan_intel",
    name: "Shodan Exposure Intel",
    category: "threat",
    description: "Queries public Shodan InternetDB (no key needed) and optional Shodan API for open ports, hostnames, CPEs, and CVEs.",
    supportedTargets: ["ip", "domain"],
    sourceName: "Shodan InternetDB",
    requiresKey: "SHODAN_API_KEY (optional)",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "robots_sitemap",
    name: "Robots & Security.txt",
    category: "web",
    description: "Checks public robots.txt disallow rules, sitemaps, and /.well-known/security.txt disclosure contacts.",
    supportedTargets: ["domain"],
    sourceName: "Public Web Files",
    defaultReliability: "high",
    depthTier: "deep",
  },
  {
    id: "bgp_asn",
    name: "BGP / ASN Routing",
    category: "network",
    description: "Queries BGPView for network prefix announcements, RIR allocation, and autonomous system ownership.",
    supportedTargets: ["ip", "domain"],
    sourceName: "BGPView",
    defaultReliability: "high",
    depthTier: "deep",
  },
  {
    id: "email_mx_intel",
    name: "Email Domain & Mail Auth",
    category: "email",
    description: "Validates syntax, identifies mail provider, detects disposable/role accounts, and checks MX, SPF, and DMARC.",
    supportedTargets: ["email"],
    sourceName: "DNS MX/TXT",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "email_breach",
    name: "Public Breach Exposure",
    category: "threat",
    description: "Checks public breach aggregators (LeakCheck Public, XposedOrNot, and optional HIBP API) for documented exposures.",
    supportedTargets: ["email"],
    sourceName: "LeakCheck + XposedOrNot",
    requiresKey: "HIBP_API_KEY (optional)",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "email_identity_pipeline",
    name: "Email Identity Pipeline",
    category: "identity",
    description:
      "Separates confirmed email-linked accounts (Gravatar v3, GitHub commit/email search, Brave exact-phrase, 1-hop links) from scored username variants and manual login-walled site checks.",
    supportedTargets: ["email"],
    sourceName: "Gravatar v3 + GitHub + Brave",
    requiresKey: "GITHUB_TOKEN, GRAVATAR_API_KEY, BRAVE_SEARCH_API_KEY (optional)",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "gravatar_lookup",
    name: "Gravatar v3 Profile Lookup",
    category: "identity",
    description: "Checks Gravatar v3 SHA-256 profiles including verified_accounts and self-published links.",
    supportedTargets: [],
    sourceName: "Gravatar v3 API",
    requiresKey: "GRAVATAR_API_KEY (optional)",
    defaultReliability: "high",
    depthTier: "standard",
  },
  {
    id: "username_scan",
    name: "Username Footprint (24 Sites)",
    category: "social",
    description: "Checks 24 public platforms with per-site rules and typed found / not_found / unknown outcomes.",
    supportedTargets: ["username"],
    sourceName: "Public APIs & HTTP",
    defaultReliability: "medium",
    depthTier: "quick",
  },
  {
    id: "github_intel",
    name: "GitHub Intelligence",
    category: "social",
    description: "Retrieves public GitHub profile details, company, location, website, social links, and top repositories.",
    supportedTargets: ["username"],
    sourceName: "GitHub REST API",
    requiresKey: "GITHUB_TOKEN (optional)",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "phone_intel",
    name: "Phone Number Intelligence",
    category: "identity",
    description: "Parses and validates E.164/international phone numbers, country code, calling prefix, and line type.",
    supportedTargets: ["phone"],
    sourceName: "libphonenumber",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "web_search_ddg",
    name: "Public Web Discovery",
    category: "web",
    description: "Discovers public entities and references via DuckDuckGo Instant Answer and Wikipedia OpenSearch APIs.",
    supportedTargets: ["domain", "name", "username", "ip", "email"],
    sourceName: "DuckDuckGo + Wikipedia",
    defaultReliability: "medium",
    depthTier: "standard",
  },
  {
    id: "wayback_history",
    name: "Wayback Machine Archive",
    category: "web",
    description: "Retrieves historical capture dates and archived snapshots from the Internet Archive CDX API.",
    supportedTargets: ["domain"],
    sourceName: "Internet Archive",
    defaultReliability: "high",
    depthTier: "deep",
  },
  {
    id: "image_exif",
    name: "Image Metadata & EXIF",
    category: "media",
    description: "Extracts GPS coordinates, camera make/model, lens, timestamps, software, author, dimensions, and SHA-256 hash.",
    supportedTargets: ["image"],
    sourceName: "Local EXIF Parser",
    defaultReliability: "high",
    depthTier: "quick",
  },
  {
    id: "image_vision_vl",
    name: "Nemotron VL Image Analysis",
    category: "media",
    description: "Multimodal visual intelligence using NVIDIA Nemotron VL to identify visible text, logos, locations, and objects.",
    supportedTargets: ["image"],
    sourceName: "NVIDIA Nemotron VL",
    defaultReliability: "medium",
    depthTier: "quick",
  },
];

export function getToolCatalog(): ToolDefinition[] {
  return BASE_TOOLS.map((t) => ({
    ...t,
    confidenceWeight: getToolWeight(t.id),
  }));
}

export function getToolDefinition(toolId: string): ToolDefinition | undefined {
  return getToolCatalog().find((t) => t.id === toolId);
}

export function selectToolsForTarget(targetType: TargetType, depth: "quick" | "standard" | "deep"): string[] {
  const rank = { quick: 1, standard: 2, deep: 3 };
  const maxRank = rank[depth];
  return BASE_TOOLS.filter(
    (t) => t.supportedTargets.includes(targetType) && rank[t.depthTier] <= maxRank
  ).map((t) => t.id);
}

function hasUsefulData(data: Record<string, any>): boolean {
  return Object.values(data).some((v) => {
    if (v === null || v === undefined || v === "" || v === false) return false;
    if (Array.isArray(v)) return v.length > 0;
    if (typeof v === "object") return Object.keys(v).length > 0;
    return true;
  });
}

export async function executeTool(
  toolId: string,
  target: string,
  signal?: AbortSignal
): Promise<ToolExecutionResult> {
  const def = getToolDefinition(toolId);
  const start = Date.now();
  const executedAt = new Date().toISOString();

  if (!def) {
    return {
      toolId,
      toolName: toolId,
      category: "web",
      target,
      status: "error",
      elapsedMs: 0,
      sourceName: "Unknown",
      reliability: "low",
      data: {},
      error: `Unknown tool ID: ${toolId}`,
      executedAt,
    };
  }

  try {
    let outcome: { data: Record<string, any>; sourceUrl?: string };
    switch (toolId) {
      case "dns_lookup": outcome = await toolDnsLookup(target); break;
      case "subdomain_enum": outcome = await toolSubdomainEnum(target, signal); break;
      case "whois_rdap": outcome = await toolWhoisRdap(target, signal); break;
      case "ssl_cert": outcome = await toolSslCert(target, signal); break;
      case "http_probe": outcome = await toolHttpProbe(target, signal); break;
      case "ip_geo": outcome = await toolIpGeo(target, signal); break;
      case "shodan_intel": outcome = await toolShodanIntel(target, signal); break;
      case "robots_sitemap": outcome = await toolRobotsSitemap(target, signal); break;
      case "bgp_asn": outcome = await toolBgpAsn(target, signal); break;
      case "email_mx_intel": outcome = await toolEmailMxIntel(target); break;
      case "email_breach": outcome = await toolEmailBreach(target, signal); break;
      case "email_identity_pipeline": outcome = await toolEmailIdentityPipeline(target, signal); break;
      case "gravatar_lookup": outcome = await toolGravatarLookup(target, signal); break;
      case "username_scan": outcome = await toolUsernameScan(target, signal); break;
      case "github_intel": outcome = await toolGithubIntel(target, signal); break;
      case "phone_intel": outcome = toolPhoneIntel(target); break;
      case "web_search_ddg": outcome = await toolWebSearchPublic(target, signal); break;
      case "wayback_history": outcome = await toolWaybackHistory(target, signal); break;
      case "image_exif": outcome = await toolImageExif(target); break;
      case "image_vision_vl": outcome = await toolImageVisionVL(target, signal); break;
      default: throw new Error(`Handler not implemented for ${toolId}`);
    }

    const useful = hasUsefulData(outcome.data);
    return {
      toolId: def.id,
      toolName: def.name,
      category: def.category,
      target,
      status: useful ? "ok" : "empty",
      elapsedMs: Date.now() - start,
      sourceName: def.sourceName,
      sourceUrl: outcome.sourceUrl,
      reliability: def.defaultReliability,
      data: outcome.data,
      note: useful ? undefined : "No public records returned for this target.",
      executedAt,
    };
  } catch (err) {
    return {
      toolId: def.id,
      toolName: def.name,
      category: def.category,
      target,
      status: "error",
      elapsedMs: Date.now() - start,
      sourceName: def.sourceName,
      reliability: def.defaultReliability,
      data: {},
      error: err instanceof Error ? err.message : String(err),
      executedAt,
    };
  }
}
