import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { isPrivateOrReservedIp, validatePublicHttpTarget } from "../security.js";

async function safeFetchJson(url: string, timeoutMs = 9000, signal?: AbortSignal): Promise<any | null> {
  try {
    const combined = signal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([AbortSignal.timeout(timeoutMs), signal])
      : AbortSignal.timeout(timeoutMs);
    const res = await fetch(url, {
      headers: { "User-Agent": "OSINT-AI-Platform/2.0 (+https://github.com/AHMEDMA02/OSINT_AI)", Accept: "application/json" },
      signal: combined,
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function toolDnsLookup(target: string): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const clean = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (net.isIP(clean)) {
    let ptr: string[] = [];
    try {
      ptr = await dns.reverse(clean);
    } catch {
      ptr = [];
    }
    return { data: { type: "ip", target: clean, PTR: ptr } };
  }

  const safe = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [A, AAAA, MX, TXT, NS, CNAME, SOA, DMARC] = await Promise.all([
    safe(() => dns.resolve4(clean), [] as string[]),
    safe(() => dns.resolve6(clean), [] as string[]),
    safe(async () => (await dns.resolveMx(clean)).sort((a, b) => a.priority - b.priority).map((r) => `${r.priority} ${r.exchange}`), [] as string[]),
    safe(async () => (await dns.resolveTxt(clean)).map((r) => r.join("")), [] as string[]),
    safe(() => dns.resolveNs(clean), [] as string[]),
    safe(() => dns.resolveCname(clean), [] as string[]),
    safe(async () => {
      const s = await dns.resolveSoa(clean);
      return `${s.nsname} ${s.hostmaster} (serial ${s.serial})`;
    }, ""),
    safe(async () => (await dns.resolveTxt(`_dmarc.${clean}`)).map((r) => r.join("")), [] as string[]),
  ]);

  const spfRecord = TXT.find((t) => t.toLowerCase().startsWith("v=spf1")) || null;
  const dmarcRecord = DMARC.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;

  return {
    data: {
      domain: clean,
      A,
      AAAA,
      MX,
      TXT: TXT.slice(0, 25),
      NS,
      CNAME,
      SOA: SOA || undefined,
      emailSecurity: {
        hasSpf: Boolean(spfRecord),
        spfRecord,
        hasDmarc: Boolean(dmarcRecord),
        dmarcRecord,
      },
    },
    sourceUrl: `https://dns.google/resolve?name=${encodeURIComponent(clean)}`,
  };
}

export async function toolSubdomainEnum(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const domain = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  const hosts = new Map<string, { host: string; ip?: string; source: string; resolves?: boolean }>();

  const [crtRes, htText] = await Promise.all([
    safeFetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, 12000, signal),
    (async () => {
      try {
        const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
          signal: AbortSignal.timeout(9000),
          headers: { "User-Agent": "OSINT-AI-Platform/2.0" },
        });
        if (!res.ok) return "";
        return await res.text();
      } catch {
        return "";
      }
    })(),
  ]);

  if (Array.isArray(crtRes)) {
    for (const row of crtRes) {
      const nv = String(row?.name_value || "");
      for (const line of nv.split(/\s+/)) {
        const host = line.trim().toLowerCase().replace(/^\*\./, "");
        if (host && (host === domain || host.endsWith(`.${domain}`)) && !host.includes("*")) {
          if (!hosts.has(host)) hosts.set(host, { host, source: "crt.sh" });
        }
      }
      if (hosts.size >= 80) break;
    }
  }

  if (htText && !htText.toLowerCase().includes("error") && htText.includes(",")) {
    for (const line of htText.split(/\r?\n/)) {
      if (!line.includes(",")) continue;
      const [rawHost, rawIp] = line.split(",");
      const host = rawHost.trim().toLowerCase();
      const ip = rawIp?.trim();
      if (host && (host === domain || host.endsWith(`.${domain}`))) {
        hosts.set(host, { host, ip, source: hosts.has(host) ? "crt.sh+hackertarget" : "hackertarget" });
      }
      if (hosts.size >= 100) break;
    }
  }

  // Actively verify resolution on top 25 discovered subdomains
  const list = [...hosts.values()].slice(0, 60);
  await Promise.all(
    list.slice(0, 25).map(async (entry) => {
      if (entry.ip) {
        entry.resolves = true;
        return;
      }
      try {
        const addrs = await dns.resolve4(entry.host);
        if (addrs.length) {
          entry.ip = addrs[0];
          entry.resolves = true;
        }
      } catch {
        entry.resolves = false;
      }
    })
  );

  return {
    data: {
      domain,
      totalDiscovered: list.length,
      resolvedCount: list.filter((h) => h.resolves).length,
      subdomains: list,
    },
    sourceUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
  };
}

export async function toolWhoisRdap(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const clean = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  const isIp = net.isIP(clean) !== 0;
  const endpoint = isIp
    ? `https://rdap.org/ip/${encodeURIComponent(clean)}`
    : `https://rdap.org/domain/${encodeURIComponent(clean)}`;
  const d = await safeFetchJson(endpoint, 11000, signal);
  if (!d) return { data: {}, sourceUrl: endpoint };

  if (isIp) {
    return {
      data: {
        ip: clean,
        name: d.name || undefined,
        handle: d.handle || undefined,
        type: d.type || undefined,
        country: d.country || undefined,
        startAddress: d.startAddress || undefined,
        endAddress: d.endAddress || undefined,
        status: d.status || [],
        events: Array.isArray(d.events)
          ? d.events.map((e: any) => ({ action: e.eventAction, date: e.eventDate }))
          : [],
      },
      sourceUrl: endpoint,
    };
  }

  let registrar = "";
  let abuseEmail = "";
  let org = "";
  if (Array.isArray(d.entities)) {
    for (const ent of d.entities) {
      const roles: string[] = ent.roles || [];
      const vcard = ent.vcardArray?.[1];
      if (Array.isArray(vcard)) {
        const fn = vcard.find((x: any) => x[0] === "fn")?.[3];
        const em = vcard.find((x: any) => x[0] === "email")?.[3];
        if (roles.includes("registrar") && fn) registrar = String(fn);
        if (roles.includes("registrant") && fn) org = String(fn);
        if (roles.includes("abuse") && em) abuseEmail = String(em);
        if (!abuseEmail && em) abuseEmail = String(em);
      }
      if (Array.isArray(ent.entities)) {
        for (const sub of ent.entities) {
          const svcard = sub.vcardArray?.[1];
          const em = Array.isArray(svcard) ? svcard.find((x: any) => x[0] === "email")?.[3] : null;
          if (em && !abuseEmail) abuseEmail = String(em);
        }
      }
    }
  }

  const events: Record<string, string> = {};
  if (Array.isArray(d.events)) {
    for (const ev of d.events) {
      if (ev.eventAction && ev.eventDate) events[ev.eventAction] = ev.eventDate;
    }
  }

  return {
    data: {
      domain: d.ldhName || clean,
      registrar: registrar || undefined,
      registrantOrg: org || undefined,
      abuseEmail: abuseEmail || undefined,
      nameservers: Array.isArray(d.nameservers) ? d.nameservers.map((n: any) => n.ldhName).filter(Boolean) : [],
      status: d.status || [],
      created: events.registration,
      updated: events["last changed"],
      expires: events.expiration,
      dnssec: d.secureDNS?.delegationSigned ?? undefined,
    },
    sourceUrl: endpoint,
  };
}

function inspectLiveTls(host: string): Promise<Record<string, any> | null> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port: 443, servername: host, rejectUnauthorized: false, timeout: 6000 },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          socket.end();
          if (!cert || !cert.subject) return resolve(null);
          const san = cert.subjectaltname
            ? cert.subjectaltname.split(",").map((s) => s.trim().replace(/^DNS:/, "")).slice(0, 30)
            : [];
          resolve({
            subjectCN: cert.subject.CN,
            subjectOrg: cert.subject.O,
            issuerCN: cert.issuer?.CN,
            issuerOrg: cert.issuer?.O,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            fingerprint256: cert.fingerprint256,
            serialNumber: cert.serialNumber,
            protocol,
            cipher: cipher?.name,
            san,
          });
        } catch {
          socket.destroy();
          resolve(null);
        }
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => {
      socket.destroy();
      resolve(null);
    });
  });
}

export async function toolSslCert(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const host = target.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    throw new Error("Refusing TLS inspection on private/reserved IP.");
  }

  const [liveCert, crtData] = await Promise.all([
    validatePublicHttpTarget(`https://${host}`).then(() => inspectLiveTls(host)).catch(() => null),
    net.isIP(host) ? Promise.resolve(null) : safeFetchJson(`https://crt.sh/?q=${encodeURIComponent(host)}&output=json`, 11000, signal),
  ]);

  const historical: any[] = [];
  const seen = new Set<string>();
  if (Array.isArray(crtData)) {
    for (const row of crtData) {
      const key = `${row.common_name}:${row.issuer_name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      historical.push({
        commonName: row.common_name,
        issuer: row.issuer_name,
        notBefore: row.not_before,
        notAfter: row.not_after,
      });
      if (historical.length >= 15) break;
    }
  }

  if (!liveCert && historical.length === 0) {
    return { data: {}, sourceUrl: `https://crt.sh/?q=${encodeURIComponent(host)}` };
  }

  return {
    data: { host, liveCertificate: liveCert, transparencyCount: historical.length, historical },
    sourceUrl: `https://crt.sh/?q=${encodeURIComponent(host)}`,
  };
}

export async function toolHttpProbe(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const url = await validatePublicHttpTarget(target);
  const combined = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([AbortSignal.timeout(9000), signal])
    : AbortSignal.timeout(9000);

  const res = await fetch(url.toString(), {
    method: "GET",
    redirect: "follow",
    headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINT-AI-Platform/2.0)" },
    signal: combined,
  });

  // Ensure redirect didn't land on private IP
  await validatePublicHttpTarget(res.url);

  const html = (await res.text()).slice(0, 60000);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim().slice(0, 200) : null;
  const metaDesc = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1] || null;

  const h = (name: string) => res.headers.get(name);
  const securityHeaders = {
    strictTransportSecurity: Boolean(h("strict-transport-security")),
    contentSecurityPolicy: Boolean(h("content-security-policy")),
    xFrameOptions: h("x-frame-options") || false,
    xContentTypeOptions: h("x-content-type-options") || false,
    referrerPolicy: h("referrer-policy") || false,
    permissionsPolicy: Boolean(h("permissions-policy")),
  };

  const missingSecurityHeaders = Object.entries(securityHeaders)
    .filter(([, v]) => !v)
    .map(([k]) => k);

  const technologies: string[] = [];
  if (h("server")) technologies.push(`Server: ${h("server")}`);
  if (h("x-powered-by")) technologies.push(`Powered-By: ${h("x-powered-by")}`);
  if (h("cf-ray")) technologies.push("Cloudflare CDN");
  if (h("x-vercel-id")) technologies.push("Vercel");
  if (h("x-amz-cf-id")) technologies.push("AWS CloudFront");
  if (generator) technologies.push(`Generator: ${generator}`);
  if (/wp-content|wp-includes/i.test(html)) technologies.push("WordPress");
  if (/__NEXT_DATA__/i.test(html)) technologies.push("Next.js");
  if (/__NUXT__/i.test(html)) technologies.push("Nuxt.js");

  return {
    data: {
      url: res.url,
      statusCode: res.status,
      title,
      metaDescription: metaDesc?.slice(0, 240) || undefined,
      server: h("server") || undefined,
      contentType: h("content-type") || undefined,
      securityHeaders,
      missingSecurityHeaders,
      technologies,
    },
    sourceUrl: res.url,
  };
}

export async function toolIpGeo(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  let ip = target.trim();
  if (!net.isIP(ip)) {
    const cleanHost = ip.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    const resolved = await dns.resolve4(cleanHost).catch(() => []);
    if (!resolved.length) return { data: {} };
    ip = resolved[0];
  }
  if (isPrivateOrReservedIp(ip)) {
    return { data: { ip, isPrivate: true, note: "Private/reserved IP — no public geolocation exists." } };
  }

  const endpoints: Array<[string, string]> = [
    ["ipwho.is", `https://ipwho.is/${encodeURIComponent(ip)}`],
    ["ipapi.co", `https://ipapi.co/${encodeURIComponent(ip)}/json/`],
    ["freeipapi", `https://freeipapi.com/api/json/${encodeURIComponent(ip)}`],
    ["ip-api", `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,hosting,proxy,mobile`],
  ];

  for (const [source, url] of endpoints) {
    const d = await safeFetchJson(url, 8000, signal);
    if (!d || d.success === false || d.status === "fail") continue;
    const country = d.country || d.country_name || d.countryName || "";
    const city = d.city || d.cityName || "";
    if (!country && !city) continue;
    const lat = Number(d.latitude ?? d.lat ?? 0) || 0;
    const lon = Number(d.longitude ?? d.lon ?? 0) || 0;
    return {
      data: {
        ip,
        country,
        countryCode: d.country_code || d.countryCode || undefined,
        region: d.region || d.regionName || d.region_name || undefined,
        city: city || undefined,
        lat,
        lon,
        timezone: typeof d.timezone === "string" ? d.timezone : d.timezone?.id || undefined,
        isp: d.isp || d.connection?.isp || d.org || undefined,
        org: d.org || d.connection?.org || undefined,
        asn: d.connection?.asn ? `AS${d.connection.asn}` : d.asn || d.as || undefined,
        isHosting: typeof d.hosting === "boolean" ? d.hosting : undefined,
        isProxy: typeof d.proxy === "boolean" ? d.proxy : d.security?.proxy ?? undefined,
        source,
      },
      sourceUrl: url,
    };
  }
  return { data: {} };
}

export async function toolShodanIntel(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  let ip = target.trim();
  if (!net.isIP(ip)) {
    const cleanHost = ip.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    const resolved = await dns.resolve4(cleanHost).catch(() => []);
    if (!resolved.length) return { data: {} };
    ip = resolved[0];
  }
  if (isPrivateOrReservedIp(ip)) {
    return { data: { ip, note: "Private/reserved IP cannot be queried on Shodan." } };
  }

  // Always try Shodan InternetDB (free, public, no API key required!)
  const internetDbUrl = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  const idb = await safeFetchJson(internetDbUrl, 9000, signal);

  let fullShodan: any = null;
  const apiKey = process.env.SHODAN_API_KEY?.trim();
  if (apiKey) {
    fullShodan = await safeFetchJson(
      `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`,
      10000,
      signal
    );
  }

  if (!idb && (!fullShodan || fullShodan.error)) {
    return { data: {}, sourceUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}` };
  }

  const ports: number[] = fullShodan?.ports || idb?.ports || [];
  const hostnames: string[] = fullShodan?.hostnames || idb?.hostnames || [];
  const vulns: string[] = fullShodan?.vulns
    ? Object.keys(fullShodan.vulns)
    : idb?.vulns || [];
  const cpes: string[] = idb?.cpes || [];
  const tags: string[] = fullShodan?.tags || idb?.tags || [];

  return {
    data: {
      ip,
      ports,
      hostnames,
      vulns,
      cpes,
      tags,
      org: fullShodan?.org || undefined,
      isp: fullShodan?.isp || undefined,
      asn: fullShodan?.asn || undefined,
      os: fullShodan?.os || undefined,
      dataSource: fullShodan && !fullShodan.error ? "Shodan API + InternetDB" : "Shodan InternetDB (public)",
    },
    sourceUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
  };
}

export async function toolRobotsSitemap(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const baseUrl = await validatePublicHttpTarget(target);
  const origin = baseUrl.origin;

  const fetchText = async (pathStr: string): Promise<string | null> => {
    try {
      const combined = signal && typeof AbortSignal.any === "function"
        ? AbortSignal.any([AbortSignal.timeout(7000), signal])
        : AbortSignal.timeout(7000);
      const res = await fetch(`${origin}${pathStr}`, {
        headers: { "User-Agent": "OSINT-AI-Platform/2.0" },
        signal: combined,
      });
      if (!res.ok) return null;
      return (await res.text()).slice(0, 8000);
    } catch {
      return null;
    }
  };

  const [robots, securityTxt] = await Promise.all([
    fetchText("/robots.txt"),
    fetchText("/.well-known/security.txt"),
  ]);

  if (!robots && !securityTxt) return { data: {}, sourceUrl: origin };

  const disallowedPaths = robots
    ? [...robots.matchAll(/^Disallow:\s*(.+)$/gim)].map((m) => m[1].trim()).filter(Boolean).slice(0, 25)
    : [];
  const sitemaps = robots
    ? [...robots.matchAll(/^Sitemap:\s*(.+)$/gim)].map((m) => m[1].trim()).filter(Boolean).slice(0, 10)
    : [];
  const securityContacts = securityTxt
    ? [...securityTxt.matchAll(/^Contact:\s*(.+)$/gim)].map((m) => m[1].trim()).filter(Boolean)
    : [];

  return {
    data: {
      origin,
      hasRobotsTxt: Boolean(robots),
      disallowedPaths,
      sitemaps,
      hasSecurityTxt: Boolean(securityTxt),
      securityContacts,
    },
    sourceUrl: `${origin}/robots.txt`,
  };
}

export async function toolBgpAsn(target: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  let ip = target.trim();
  if (!net.isIP(ip)) {
    const cleanHost = ip.replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    const resolved = await dns.resolve4(cleanHost).catch(() => []);
    if (!resolved.length) return { data: {} };
    ip = resolved[0];
  }
  if (isPrivateOrReservedIp(ip)) return { data: { ip, note: "Private/reserved IP." } };

  const url = `https://api.bgpview.io/ip/${encodeURIComponent(ip)}`;
  const d = await safeFetchJson(url, 9000, signal);
  if (!d?.data) return { data: {}, sourceUrl: url };

  const prefixes = Array.isArray(d.data.prefixes)
    ? d.data.prefixes.slice(0, 5).map((p: any) => ({
        prefix: p.prefix,
        asn: p.asn?.asn ? `AS${p.asn.asn}` : undefined,
        name: p.asn?.name,
        description: p.asn?.description,
        countryCode: p.asn?.country_code,
      }))
    : [];

  return {
    data: {
      ip,
      ptrRecord: d.data.ptr_record || undefined,
      rirAllocation: d.data.rir_allocation?.rir_name || undefined,
      prefixes,
    },
    sourceUrl: `https://bgpview.io/ip/${encodeURIComponent(ip)}`,
  };
}
