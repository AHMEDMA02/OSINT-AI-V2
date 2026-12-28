import type { AgentId, EntityNode, ToolExecutionResult } from "../../shared/types.js";
import type { InvestigationContext } from "./context.js";

/**
 * Deterministically converts verified tool output into traceable evidence records,
 * graph entities, typed edges, and initial categorized findings.
 */
export function ingestToolResult(
  ctx: InvestigationContext,
  agentId: AgentId,
  rootNode: EntityNode,
  res: ToolExecutionResult
): void {
  if (res.status !== "ok" || !res.data || typeof res.data !== "object") return;
  const d = res.data;

  const makeEvidence = (summary: string, snippetObj: unknown) =>
    ctx.addEvidence({
      toolId: res.toolId,
      sourceName: res.sourceName,
      sourceUrl: res.sourceUrl,
      target: res.target,
      summary,
      rawSnippet: typeof snippetObj === "string" ? snippetObj : JSON.stringify(snippetObj),
      reliability: res.reliability,
      agentId,
    });

  if (res.toolId === "dns_lookup") {
    const ev = makeEvidence(`DNS records resolved for ${res.target}`, d);
    for (const ip of d.A || []) {
      const node = ctx.addEntity({ value: ip, type: "ip", confidence: 0.96, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "resolves_to", toolId: res.toolId, evidenceId: ev.id, confidence: 0.96 });
    }
    for (const ip of d.AAAA || []) {
      const node = ctx.addEntity({ value: ip, type: "ip", confidence: 0.96, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "resolves_to_ipv6", toolId: res.toolId, evidenceId: ev.id, confidence: 0.96 });
    }
    for (const ns of d.NS || []) {
      const node = ctx.addEntity({ value: ns, type: "domain", confidence: 0.94, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "nameserver", toolId: res.toolId, evidenceId: ev.id, confidence: 0.94 });
    }
    for (const mx of d.MX || []) {
      const host = String(mx).split(/\s+/).pop()?.replace(/\.$/, "");
      if (host) {
        const node = ctx.addEntity({ value: host, type: "domain", confidence: 0.94, status: "verified", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "mail_server", toolId: res.toolId, evidenceId: ev.id, confidence: 0.94 });
      }
    }
    for (const ptr of d.PTR || []) {
      const node = ctx.addEntity({ value: ptr, type: "domain", confidence: 0.92, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "reverse_dns", toolId: res.toolId, evidenceId: ev.id, confidence: 0.92 });
    }
    const counts = [`${(d.A || []).length} A`, `${(d.AAAA || []).length} AAAA`, `${(d.MX || []).length} MX`, `${(d.NS || []).length} NS`].join(", ");
    ctx.addFinding({
      category: "infrastructure",
      title: `DNS Records Resolved (${d.type === "ip" ? (d.PTR || []).length + " PTR" : counts})`,
      detail: d.type === "ip"
        ? `Reverse DNS PTR: ${(d.PTR || []).join(", ") || "none"}`
        : `Domain ${d.domain} resolves to ${(d.A || []).slice(0, 5).join(", ") || "no IPv4"}. SPF: ${d.emailSecurity?.hasSpf ? "present" : "missing"}. DMARC: ${d.emailSecurity?.hasDmarc ? "present" : "missing"}.`,
      status: "verified",
      confidence: 0.95,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
    if (d.emailSecurity && (!d.emailSecurity.hasSpf || !d.emailSecurity.hasDmarc)) {
      ctx.addFinding({
        category: "threat",
        title: "Missing Email Authentication Record(s)",
        detail: `${d.domain} is missing ${[!d.emailSecurity.hasSpf && "SPF", !d.emailSecurity.hasDmarc && "DMARC"].filter(Boolean).join(" and ")}, increasing email spoofing risk.`,
        status: "verified",
        confidence: 0.9,
        reliability: "high",
        evidenceIds: [ev.id],
        agentId: "threat",
      });
    }
  } else if (res.toolId === "subdomain_enum") {
    const subs = Array.isArray(d.subdomains) ? d.subdomains : [];
    const ev = makeEvidence(`${subs.length} subdomains discovered for ${d.domain} (${d.resolvedCount} resolved)`, subs.slice(0, 12));
    for (const s of subs.slice(0, 20)) {
      const node = ctx.addEntity({
        value: s.host,
        type: "subdomain",
        confidence: s.resolves ? 0.93 : 0.72,
        status: s.resolves ? "verified" : "unverified",
        source: s.source || res.toolId,
        evidenceId: ev.id,
      });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "has_subdomain", toolId: res.toolId, evidenceId: ev.id });
      if (s.ip) {
        const ipNode = ctx.addEntity({ value: s.ip, type: "ip", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: node.id, toId: ipNode.id, relation: "resolves_to", toolId: res.toolId, evidenceId: ev.id });
      }
    }
    ctx.addFinding({
      category: "infrastructure",
      title: `Discovered ${d.totalDiscovered} Subdomain(s)`,
      detail: `Passive enumeration via crt.sh and HackerTarget found ${d.totalDiscovered} hostnames (${d.resolvedCount} actively resolving among top checked). Sample: ${subs.slice(0, 6).map((s: any) => s.host).join(", ")}.`,
      status: d.resolvedCount > 0 ? "verified" : "inferred",
      confidence: 0.88,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "whois_rdap") {
    const ev = makeEvidence(`RDAP registration record retrieved for ${res.target}`, d);
    if (d.registrar) {
      const node = ctx.addEntity({ value: d.registrar, type: "org", confidence: 0.95, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "registrar", toolId: res.toolId, evidenceId: ev.id });
    }
    if (d.registrantOrg || d.name) {
      const node = ctx.addEntity({ value: d.registrantOrg || d.name, type: "org", confidence: 0.93, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "registered_to", toolId: res.toolId, evidenceId: ev.id });
    }
    if (d.abuseEmail) {
      const node = ctx.addEntity({ value: d.abuseEmail, type: "email", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "abuse_contact", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "infrastructure",
      title: `RDAP Ownership: ${d.registrar || d.name || res.target}`,
      detail: d.ip
        ? `Netblock ${d.startAddress || ""} - ${d.endAddress || ""} (${d.name || "unnamed"}) registered in ${d.country || "unknown country"}.`
        : `Registered via ${d.registrar || "unknown"}. Created: ${d.created?.slice(0, 10) || "n/a"}, Expires: ${d.expires?.slice(0, 10) || "n/a"}. DNSSEC: ${d.dnssec === true ? "signed" : d.dnssec === false ? "unsigned" : "unknown"}.`,
      status: "verified",
      confidence: 0.94,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "ssl_cert") {
    const live = d.liveCertificate;
    const ev = makeEvidence(`TLS & Certificate Transparency data for ${d.host}`, live || d.historical?.slice(0, 5));
    if (live?.issuerOrg || live?.issuerCN) {
      const node = ctx.addEntity({ value: live.issuerOrg || live.issuerCN, type: "org", confidence: 0.94, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "cert_issuer", toolId: res.toolId, evidenceId: ev.id });
    }
    if (live?.subjectCN) {
      const certNode = ctx.addEntity({ value: `TLS:${live.subjectCN}`, type: "cert", confidence: 0.95, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: certNode.id, relation: "presents_cert", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "infrastructure",
      title: live ? `Active TLS Certificate (${live.protocol || "TLS"})` : `Certificate Transparency History (${d.transparencyCount})`,
      detail: live
        ? `CN=${live.subjectCN}, Issuer=${live.issuerOrg || live.issuerCN}, Valid until ${live.validTo}, SAN count=${(live.san || []).length}.`
        : `Found ${d.transparencyCount} historical certificate entries in crt.sh.`,
      status: "verified",
      confidence: 0.93,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "http_probe") {
    const ev = makeEvidence(`HTTP ${d.statusCode} response from ${d.url}`, d);
    for (const tech of d.technologies || []) {
      const node = ctx.addEntity({ value: tech, type: "technology", confidence: 0.88, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "uses_tech", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "infrastructure",
      title: `Live Web Service (HTTP ${d.statusCode})`,
      detail: `Title: "${d.title || "none"}". Detected stack: ${(d.technologies || []).join(", ") || "not disclosed"}. Missing security headers: ${(d.missingSecurityHeaders || []).join(", ") || "none"}.`,
      status: "verified",
      confidence: 0.92,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
    if ((d.missingSecurityHeaders || []).includes("strictTransportSecurity") || (d.missingSecurityHeaders || []).includes("contentSecurityPolicy")) {
      ctx.addFinding({
        category: "threat",
        title: "Missing Key HTTP Security Headers",
        detail: `${d.url} omits ${(d.missingSecurityHeaders || []).join(", ")}.`,
        status: "verified",
        confidence: 0.88,
        reliability: "high",
        evidenceIds: [ev.id],
        agentId: "threat",
      });
    }
  } else if (res.toolId === "ip_geo" && !d.isPrivate) {
    const ev = makeEvidence(`IP geolocation via ${d.source} for ${d.ip}`, d);
    const locStr = [d.city, d.region, d.country].filter(Boolean).join(", ");
    if (locStr) {
      const node = ctx.addEntity({ value: locStr, type: "location", confidence: 0.84, status: "inferred", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "located_in", toolId: res.toolId, evidenceId: ev.id, confidence: 0.84 });
    }
    if (d.org || d.isp) {
      const node = ctx.addEntity({ value: d.org || d.isp, type: "org", confidence: 0.88, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "hosted_by", toolId: res.toolId, evidenceId: ev.id });
    }
    if (d.asn) {
      const node = ctx.addEntity({ value: String(d.asn), type: "asn", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "announced_by", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "geolocation",
      title: `IP Geolocation: ${locStr || d.country}`,
      detail: `IP ${d.ip} geolocated to ${locStr} via ${d.source} (ISP/Org: ${d.isp || d.org || "unknown"}, ASN: ${d.asn || "n/a"}). IP geolocation is approximate and reflects routing/POP location.`,
      status: "inferred",
      confidence: 0.82,
      reliability: "medium",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "shodan_intel" && Array.isArray(d.ports)) {
    const ev = makeEvidence(`Shodan exposure intel for ${d.ip}: ${(d.ports || []).length} ports, ${(d.vulns || []).length} CVEs`, d);
    for (const port of (d.ports || []).slice(0, 15)) {
      const pNode = ctx.addEntity({ value: `port:${port}`, type: "port", confidence: 0.94, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: pNode.id, relation: "exposes_port", toolId: res.toolId, evidenceId: ev.id });
    }
    for (const cve of (d.vulns || []).slice(0, 15)) {
      const cNode = ctx.addEntity({ value: String(cve), type: "cve", confidence: 0.86, status: "inferred", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: cNode.id, relation: "potential_vuln", toolId: res.toolId, evidenceId: ev.id });
    }
    for (const hn of (d.hostnames || []).slice(0, 10)) {
      const hNode = ctx.addEntity({ value: hn, type: "domain", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: hNode.id, relation: "associated_host", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "threat",
      title: `Exposed Services: ${d.ports.length} Open Port(s)${d.vulns?.length ? `, ${d.vulns.length} Potential CVE(s)` : ""}`,
      detail: `Ports: ${d.ports.join(", ") || "none"}.${d.vulns?.length ? ` Associated CVEs (verify versions manually): ${d.vulns.slice(0, 8).join(", ")}.` : ""} Source: ${d.dataSource}.`,
      status: "verified",
      confidence: 0.92,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId: "threat",
    });
  } else if (res.toolId === "bgp_asn" && Array.isArray(d.prefixes)) {
    const ev = makeEvidence(`BGP routing prefixes retrieved for ${d.ip}`, d);
    const p0 = d.prefixes[0];
    if (p0?.asn) {
      const node = ctx.addEntity({ value: `${p0.asn} (${p0.name || ""})`.trim(), type: "asn", confidence: 0.94, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "bgp_origin", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "infrastructure",
      title: `BGP Routing: ${p0?.asn || "unknown ASN"} (${p0?.prefix || ""})`,
      detail: `RIR: ${d.rirAllocation || "unknown"}. Announced prefix: ${p0?.prefix || "n/a"}, org: ${p0?.description || p0?.name || "n/a"}.`,
      status: "verified",
      confidence: 0.93,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "robots_sitemap") {
    const ev = makeEvidence(`Public robots.txt / security.txt checked on ${d.origin}`, d);
    ctx.addFinding({
      category: "web",
      title: "Public Crawl & Disclosure Files Found",
      detail: `robots.txt: ${d.hasRobotsTxt ? `${(d.disallowedPaths || []).length} disallow rule(s)` : "absent"}. security.txt: ${d.hasSecurityTxt ? `present (${(d.securityContacts || []).join(", ")})` : "absent"}.`,
      status: "verified",
      confidence: 0.92,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "email_mx_intel" && d.valid) {
    const ev = makeEvidence(`Email infrastructure & auth audit for ${d.email}`, d);
    const domNode = ctx.addEntity({ value: d.domain, type: "domain", confidence: 0.98, status: "verified", source: res.toolId, evidenceId: ev.id });
    ctx.addEdge({ fromId: rootNode.id, toId: domNode.id, relation: "email_domain", toolId: res.toolId, evidenceId: ev.id });
    ctx.addFinding({
      category: "email",
      title: `Mail Provider: ${d.mailProvider}`,
      detail: `Domain ${d.domain} has ${d.mxHosts?.length || 0} MX host(s). Role account: ${d.isRoleAccount ? "yes" : "no"}. Disposable: ${d.isDisposable ? "yes" : "no"}. SPF: ${d.hasSpf ? "present" : "missing"}. DMARC: ${d.hasDmarc ? "present" : "missing"}.`,
      status: "verified",
      confidence: 0.94,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "email_breach") {
    const ev = makeEvidence(`Public breach lookup across ${(d.sourcesChecked || []).join(", ")}`, d);
    for (const b of d.breaches || []) {
      const node = ctx.addEntity({ value: `breach:${b.name}`, type: "breach", confidence: 0.93, status: "verified", source: b.source, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: node.id, relation: "exposed_in", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "exposure",
      title: d.found ? `${d.breachCount} Public Breach Exposure(s) Found` : "No Public Breach Exposures Reported",
      detail: d.found
        ? `Listed in: ${(d.sources || []).slice(0, 12).join(", ")}.${d.exposedFields?.length ? ` Exposed fields: ${d.exposedFields.join(", ")}.` : ""} Checked: ${(d.sourcesChecked || []).join(", ")}.`
        : `No documented exposures returned by ${(d.sourcesChecked || []).join(", ")}. Absence in public aggregators does not guarantee zero exposure.`,
      status: "verified",
      confidence: d.found ? 0.94 : 0.85,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId: "threat",
    });
  } else if (res.toolId === "email_identity_pipeline") {
    const summaryText =
      d.summary?.text ||
      `${(d.linkedAccounts || []).length} confirmed, ${(d.possibleMatches || []).length} possible, ${(d.sourceOutcomes || []).filter((s: any) => s.outcome === "unknown").length} could not be checked`;
    const ev = makeEvidence(`Email identity pipeline for ${d.email}: ${summaryText}`, {
      summary: d.summary,
      linkedAccounts: d.linkedAccounts,
      possibleMatches: (d.possibleMatches || []).slice(0, 12),
      sourceOutcomes: d.sourceOutcomes,
    });

    // Group A: Linked to this email (direct evidence only)
    for (const acc of d.linkedAccounts || []) {
      const evAcc = ctx.addEvidence({
        toolId: res.toolId,
        sourceName: acc.source || res.sourceName,
        sourceUrl: acc.sourceUrl || acc.url,
        target: d.email,
        summary: acc.evidenceDetail,
        rawSnippet: JSON.stringify(acc),
        reliability: "high",
        agentId,
      });
      const node = ctx.addEntity({
        value: `${acc.platform}:${acc.handle || acc.url}`,
        type: "social",
        confidence: 0.94,
        status: "verified",
        source: acc.source || res.toolId,
        evidenceId: evAcc.id,
      });
      ctx.addEdge({
        fromId: rootNode.id,
        toId: node.id,
        relation: "linked_to_email",
        toolId: res.toolId,
        evidenceId: evAcc.id,
        confidence: 0.94,
      });
      if (acc.displayName) {
        const n = ctx.addEntity({ value: acc.displayName, type: "name", confidence: 0.88, status: "verified", source: acc.source, evidenceId: evAcc.id });
        ctx.addEdge({ fromId: node.id, toId: n.id, relation: "display_name", toolId: res.toolId, evidenceId: evAcc.id });
      }
      if (acc.location) {
        const n = ctx.addEntity({ value: acc.location, type: "location", confidence: 0.8, status: "inferred", source: acc.source, evidenceId: evAcc.id });
        ctx.addEdge({ fromId: node.id, toId: n.id, relation: "self_reported_location", toolId: res.toolId, evidenceId: evAcc.id });
      }
    }

    ctx.addFinding({
      category: "identity",
      title: `Email Account Discovery: ${summaryText}`,
      detail: `Confirmed (linked to email): ${(d.linkedAccounts || []).length}. Possible matches (unverified variants): ${(d.possibleMatches || []).length}. Could not be checked (blocked/rate-limited/timeout/missing key): ${(d.sourceOutcomes || []).filter((s: any) => s.outcome === "unknown").length}. Manual check sites (not checked automatically): ${(d.manualChecks || []).map((m: any) => m.platform).join(", ")}.${d.isRoleAccount ? " Role address detected — username variant scan skipped." : ""}`,
      status: (d.linkedAccounts || []).length > 0 ? "verified" : "unverified",
      confidence: (d.linkedAccounts || []).length > 0 ? 0.92 : 0.6,
      reliability: (d.linkedAccounts || []).length > 0 ? "high" : "medium",
      evidenceIds: [ev.id],
      agentId,
    });

    // Group B: Possible matches (ownership NOT proven — never merged into confirmed identity)
    if (Array.isArray(d.possibleMatches) && d.possibleMatches.length > 0) {
      const sample = d.possibleMatches
        .slice(0, 8)
        .map((m: any) => `${m.platform}:${m.handle} (${Math.round((m.score || 0) * 100)}%)`)
        .join(", ");
      ctx.addFinding({
        category: "social",
        title: `${d.possibleMatches.length} Possible Account Match(es) (Unverified)`,
        detail: `Generated from username variants (${(d.usernameVariants || []).join(", ")}). Ownership is NOT proven from handle similarity alone. Top matches: ${sample}.`,
        status: "unverified",
        confidence: 0.45,
        reliability: "low",
        evidenceIds: [ev.id],
        agentId: "social",
      });
    }
  } else if (res.toolId === "gravatar_lookup" && d.outcome === "found" && d.profileUrl) {
    const ev = makeEvidence(`Public Gravatar v3 profile found for ${d.email}`, d);
    if (d.displayName) {
      const n = ctx.addEntity({ value: d.displayName, type: "name", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "display_name", toolId: res.toolId, evidenceId: ev.id });
    }
    if (d.currentLocation) {
      const n = ctx.addEntity({ value: d.currentLocation, type: "location", confidence: 0.8, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "self_reported_location", toolId: res.toolId, evidenceId: ev.id });
    }
    for (const acc of d.verifiedAccounts || d.accounts || []) {
      const label = acc.serviceLabel || acc.serviceType || acc.shortname || "verified";
      const val = acc.username ? `${label}:${acc.username}` : `${label}:${acc.url}`;
      const n = ctx.addEntity({ value: val, type: "social", confidence: 0.92, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "linked_profile", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "identity",
      title: `Gravatar v3 Profile: ${d.displayName || d.preferredUsername || "Found"}`,
      detail: `Public profile at ${d.profileUrl}. Verified accounts: ${(d.verifiedAccounts || []).map((a: any) => a.serviceLabel || a.serviceType).join(", ") || "none"}. Location: ${d.currentLocation || "n/a"}.`,
      status: "verified",
      confidence: 0.91,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "username_scan" && Array.isArray(d.accounts)) {
    const derivedFromEmail = Boolean(d.targetWasEmail) || res.target.includes("@");
    const unknownText = d.unknownCount ? `, ${d.unknownCount} could not be checked` : "";
    const ev = makeEvidence(
      `Scanned ${d.platformsChecked} public platforms for '${d.username}' — ${d.foundCount} match(es)${unknownText}`,
      { accounts: d.accounts, unknownCount: d.unknownCount, notFoundCount: d.notFoundCount }
    );
    for (const acc of d.accounts) {
      const sNode = ctx.addEntity({
        value: `${acc.platform}:${d.username}`,
        type: "social",
        confidence: derivedFromEmail ? 0.4 : acc.method === "public_api" ? 0.9 : 0.7,
        status: derivedFromEmail ? "unverified" : acc.method === "public_api" ? "inferred" : "unverified",
        source: res.toolId,
        evidenceId: ev.id,
      });
      ctx.addEdge({ fromId: rootNode.id, toId: sNode.id, relation: "possible_account", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "social",
      title: `Username Matches on ${d.foundCount} of ${d.platformsChecked} Platforms${derivedFromEmail ? " (Possible Match)" : ""}`,
      detail: d.foundCount
        ? `Matched: ${d.accounts.map((a: any) => `${a.platform} (${a.method})`).join(", ")}.${unknownText ? ` Unknown/blocked: ${d.unknownCount}.` : ""} ${derivedFromEmail ? "Derived from email local part — ownership is NOT proven." : "Identical usernames across sites do not prove single ownership without corroboration."}`
        : `No matching public accounts confirmed across checked platforms${unknownText}.`,
      status: derivedFromEmail ? "unverified" : d.accounts.some((a: any) => a.method === "public_api") ? "inferred" : "unverified",
      confidence: derivedFromEmail ? 0.4 : d.foundCount > 0 ? 0.75 : 0.65,
      reliability: derivedFromEmail ? "low" : "medium",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "github_intel" && d.login) {
    const derivedFromEmail = Boolean(d.targetWasEmail) || res.target.includes("@");
    const ev = makeEvidence(
      derivedFromEmail
        ? `Possible GitHub match @${d.login} derived from email local part (ownership NOT proven)`
        : `GitHub public profile retrieved for @${d.login}`,
      d
    );
    const ghNode = ctx.addEntity({
      value: `github:${d.login}`,
      type: "social",
      confidence: derivedFromEmail ? 0.4 : 0.96,
      status: derivedFromEmail ? "unverified" : "verified",
      source: res.toolId,
      evidenceId: ev.id,
    });
    ctx.addEdge({
      fromId: rootNode.id,
      toId: ghNode.id,
      relation: derivedFromEmail ? "possible_match" : "github_profile",
      toolId: res.toolId,
      evidenceId: ev.id,
    });
    if (!derivedFromEmail) {
      if (d.name) {
        const n = ctx.addEntity({ value: d.name, type: "name", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: ghNode.id, toId: n.id, relation: "profile_name", toolId: res.toolId, evidenceId: ev.id });
      }
      if (d.company) {
        const n = ctx.addEntity({ value: d.company, type: "org", confidence: 0.85, status: "verified", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: ghNode.id, toId: n.id, relation: "affiliated_org", toolId: res.toolId, evidenceId: ev.id });
      }
      if (d.location) {
        const n = ctx.addEntity({ value: d.location, type: "location", confidence: 0.8, status: "inferred", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: ghNode.id, toId: n.id, relation: "self_reported_location", toolId: res.toolId, evidenceId: ev.id });
      }
    }
    ctx.addFinding({
      category: "social",
      title: derivedFromEmail
        ? `Possible GitHub Match: @${d.login} (Unverified)`
        : `GitHub Profile: @${d.login} (${d.publicRepos} public repos)`,
      detail: `${derivedFromEmail ? "Matched only by email local part — ownership NOT proven. " : ""}Name: ${d.name || "n/a"}, Company: ${d.company || "n/a"}, Location: ${d.location || "n/a"}, Followers: ${d.followers}, Created: ${d.createdAt?.slice(0, 10) || "n/a"}.`,
      status: derivedFromEmail ? "unverified" : "verified",
      confidence: derivedFromEmail ? 0.4 : 0.95,
      reliability: derivedFromEmail ? "low" : "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "phone_intel") {
    const ev = makeEvidence(`Phone number parsed and validated: ${d.e164 || d.input}`, d);
    if (d.country) {
      const n = ctx.addEntity({ value: `Country: ${d.country}`, type: "location", confidence: 0.9, status: "verified", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "country_code", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "identity",
      title: `Phone Validation: ${d.valid ? "Valid" : "Invalid"} (${d.country || "Unknown region"})`,
      detail: `Formatted: ${d.international || d.input}. Calling code: ${d.countryCallingCode || "n/a"}. Line type: ${d.lineType || "unknown"}.`,
      status: d.valid ? "verified" : "unverified",
      confidence: d.valid ? 0.94 : 0.6,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "web_search_ddg") {
    const ev = makeEvidence(`Public reference search results for '${d.query}'`, d);
    for (const hit of (d.wikipediaHits || []).slice(0, 4)) {
      if (hit.url) {
        const uNode = ctx.addEntity({ value: hit.url, type: "url", confidence: 0.78, status: "inferred", source: res.toolId, evidenceId: ev.id });
        ctx.addEdge({ fromId: rootNode.id, toId: uNode.id, relation: "web_reference", toolId: res.toolId, evidenceId: ev.id });
      }
    }
    ctx.addFinding({
      category: "web",
      title: `Public Web References (${(d.wikipediaHits || []).length} Wikipedia, ${(d.relatedTopics || []).length} DDG)`,
      detail: d.abstract
        ? `${d.abstract.slice(0, 260)} (Source: ${d.abstractSource || "DuckDuckGo"})`
        : `Topics found: ${(d.wikipediaHits || []).map((w: any) => w.title).join(", ") || (d.relatedTopics || []).slice(0, 3).map((t: any) => t.text).join(" | ")}.`,
      status: "inferred",
      confidence: 0.76,
      reliability: "medium",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "wayback_history") {
    const ev = makeEvidence(`Wayback Machine snapshots for ${d.domain}: ${d.snapshotCount} captures`, d.snapshots?.slice(0, 8));
    ctx.addFinding({
      category: "web",
      title: `Archive History: ${d.snapshotCount} Captures (${d.firstSeen} – ${d.lastSeen})`,
      detail: `Internet Archive records show public snapshots for ${d.domain} spanning from ${d.firstSeen} to ${d.lastSeen}.`,
      status: "verified",
      confidence: 0.92,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "image_exif") {
    const ev = makeEvidence(`Local EXIF metadata extracted for ${d.filename}`, d);
    if (d.gps) {
      const locNode = ctx.addEntity({
        value: `${d.gps.latitude}, ${d.gps.longitude}`,
        type: "location",
        confidence: 0.96,
        status: "verified",
        source: res.toolId,
        evidenceId: ev.id,
      });
      ctx.addEdge({ fromId: rootNode.id, toId: locNode.id, relation: "gps_metadata", toolId: res.toolId, evidenceId: ev.id });
    }
    if (d.author) {
      const n = ctx.addEntity({ value: d.author, type: "name", confidence: 0.85, status: "inferred", source: res.toolId, evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "metadata_author", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "media",
      title: `Image Metadata (${d.sizeKb} KB${d.hasGps ? " · GPS Present" : ""})`,
      detail: `SHA-256: ${String(d.sha256 || "").slice(0, 16)}… Device: ${d.device ? `${d.device.make || ""} ${d.device.model || ""}`.trim() : "none"}. GPS: ${d.gps ? `${d.gps.latitude}, ${d.gps.longitude}` : "none embedded"}. Software: ${d.software || "none"}.`,
      status: "verified",
      confidence: 0.96,
      reliability: "high",
      evidenceIds: [ev.id],
      agentId,
    });
  } else if (res.toolId === "image_vision_vl") {
    const ev = makeEvidence("NVIDIA Nemotron VL visual clue analysis", d);
    const orgs = Array.isArray(d.organizationsOrLogos) ? d.organizationsOrLogos : [];
    const locs = Array.isArray(d.locationClues) ? d.locationClues : [];
    const visibleText = Array.isArray(d.visibleText) ? d.visibleText : [];
    for (const org of orgs) {
      const n = ctx.addEntity({ value: String(org), type: "org", confidence: 0.72, status: "inferred", source: "nemotron-vl", evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "visible_logo_or_org", toolId: res.toolId, evidenceId: ev.id });
    }
    for (const loc of locs) {
      const n = ctx.addEntity({ value: String(loc), type: "location", confidence: 0.6, status: "unverified", source: "nemotron-vl", evidenceId: ev.id });
      ctx.addEdge({ fromId: rootNode.id, toId: n.id, relation: "visual_location_clue", toolId: res.toolId, evidenceId: ev.id });
    }
    ctx.addFinding({
      category: "media",
      title: "Visual Intelligence Analysis (Nemotron VL)",
      detail: `${d.sceneDescription || "Image analyzed."}${visibleText.length ? ` Visible text: ${visibleText.join(", ")}.` : ""}`,
      status: "inferred",
      confidence: 0.74,
      reliability: "medium",
      evidenceIds: [ev.id],
      agentId,
    });
  }
}
