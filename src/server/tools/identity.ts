import dns from "node:dns/promises";
import crypto from "node:crypto";
import { parsePhoneNumberFromString } from "libphonenumber-js";
import {
  MANUAL_CHECK_PLATFORMS,
  ROLE_PREFIXES,
  runSingleUsernameScan,
  toolEmailIdentityPipeline,
  typedFetch,
  USERNAME_PLATFORMS,
} from "./emailPipeline.js";

export { toolEmailIdentityPipeline };

const DISPOSABLE_DOMAINS = new Set([
  "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
  "throwawaymail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
  "getnada.com", "temp-mail.org", "dispostable.com", "fakeinbox.com",
]);

async function fetchJson(url: string, timeoutMs = 8000, headers: Record<string, string> = {}, signal?: AbortSignal): Promise<any | null> {
  try {
    const combined = signal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([AbortSignal.timeout(timeoutMs), signal])
      : AbortSignal.timeout(timeoutMs);
    const res = await fetch(url, {
      headers: { "User-Agent": "OSINT-AI-Platform/2.0", Accept: "application/json", ...headers },
      signal: combined,
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function toolEmailMxIntel(email: string): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const clean = email.trim().toLowerCase();
  const [localPart, domain] = clean.split("@");
  if (!localPart || !domain || !domain.includes(".")) {
    return { data: { valid: false, email: clean, note: "Invalid email syntax." } };
  }

  const safe = async <T>(fn: () => Promise<T>, fb: T): Promise<T> => {
    try { return await fn(); } catch { return fb; }
  };

  const [mx, txt, dmarc] = await Promise.all([
    safe(() => dns.resolveMx(domain), []),
    safe(async () => (await dns.resolveTxt(domain)).map((r) => r.join("")), [] as string[]),
    safe(async () => (await dns.resolveTxt(`_dmarc.${domain}`)).map((r) => r.join("")), [] as string[]),
  ]);

  const mxHosts = mx.sort((a, b) => a.priority - b.priority).map((r) => r.exchange.toLowerCase());
  const mxJoined = mxHosts.join(" ");
  let mailProvider = "Custom / Unknown";
  if (/google|aspmx/i.test(mxJoined)) mailProvider = "Google Workspace / Gmail";
  else if (/outlook|protection\.outlook/i.test(mxJoined)) mailProvider = "Microsoft 365 / Outlook";
  else if (/protonmail|proton\.ch/i.test(mxJoined)) mailProvider = "Proton Mail";
  else if (/yahoodns/i.test(mxJoined)) mailProvider = "Yahoo Mail";
  else if (/icloud|mail\.me\.com/i.test(mxJoined)) mailProvider = "Apple iCloud";
  else if (/fastmail/i.test(mxJoined)) mailProvider = "Fastmail";
  else if (/zoho/i.test(mxJoined)) mailProvider = "Zoho Mail";
  else if (/mimecast/i.test(mxJoined)) mailProvider = "Mimecast";
  else if (/pphosted|proofpoint/i.test(mxJoined)) mailProvider = "Proofpoint";

  const spf = txt.find((t) => t.toLowerCase().startsWith("v=spf1")) || null;
  const dmarcRec = dmarc.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;

  return {
    data: {
      valid: true,
      email: clean,
      localPart,
      domain,
      isRoleAccount: ROLE_PREFIXES.has(localPart),
      isDisposable: DISPOSABLE_DOMAINS.has(domain),
      hasMxRecords: mxHosts.length > 0,
      mxHosts,
      mailProvider,
      hasSpf: Boolean(spf),
      spfRecord: spf,
      hasDmarc: Boolean(dmarcRec),
      dmarcRecord: dmarcRec,
    },
    sourceUrl: `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`,
  };
}

export async function toolEmailBreach(email: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const clean = email.trim().toLowerCase();
  const [lc, xon] = await Promise.all([
    fetchJson(`https://leakcheck.io/api/public?check=${encodeURIComponent(clean)}`, 10000, {}, signal),
    fetchJson(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(clean)}`, 10000, {}, signal),
  ]);

  let hibpSources: Array<{ name: string; breachDate?: string; dataClasses?: string[] }> = [];
  const hibpKey = process.env.HIBP_API_KEY?.trim();
  if (hibpKey) {
    const hibpData = await fetchJson(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(clean)}?truncateResponse=false`,
      10000,
      { "hibp-api-key": hibpKey, "user-agent": "OSINT-AI-Platform" },
      signal
    );
    if (Array.isArray(hibpData)) {
      hibpSources = hibpData.map((b: any) => ({
        name: String(b.Name || b.Title || "").trim(),
        breachDate: b.BreachDate,
        dataClasses: b.DataClasses,
      }));
    }
  }

  const sources = new Set<string>();
  const details: Array<{ name: string; date?: string; dataClasses?: string[]; source: string }> = [];

  if (lc?.success && Array.isArray(lc.sources)) {
    for (const s of lc.sources) {
      const name = String(s?.name || "").trim();
      if (name && !sources.has(name.toLowerCase())) {
        sources.add(name.toLowerCase());
        details.push({ name, date: s?.date || undefined, source: "LeakCheck Public" });
      }
    }
  }

  if (xon && Array.isArray(xon.breaches)) {
    const flat = xon.breaches.flat().map((x: any) => String(x || "").trim()).filter(Boolean);
    for (const name of flat) {
      if (!sources.has(name.toLowerCase())) {
        sources.add(name.toLowerCase());
        details.push({ name, source: "XposedOrNot" });
      }
    }
  }

  for (const h of hibpSources) {
    if (h.name && !sources.has(h.name.toLowerCase())) {
      sources.add(h.name.toLowerCase());
      details.push({ name: h.name, date: h.breachDate, dataClasses: h.dataClasses, source: "Have I Been Pwned" });
    }
  }

  const sourcesChecked = ["LeakCheck Public", "XposedOrNot", ...(hibpKey ? ["Have I Been Pwned"] : [])];
  details.sort((a, b) => a.name.localeCompare(b.name));

  return {
    data: {
      email: clean,
      found: details.length > 0,
      breachCount: details.length,
      sources: details.map((d) => d.name),
      breaches: details,
      exposedFields: Array.isArray(lc?.fields) ? lc.fields : [],
      sourcesChecked,
    },
    sourceUrl: `https://xposedornot.com/`,
  };
}

export async function toolGravatarLookup(email: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const clean = email.trim().toLowerCase();
  const hash = crypto.createHash("sha256").update(clean).digest("hex");
  const url = `https://api.gravatar.com/v3/profiles/${hash}`;
  const apiKey = process.env.GRAVATAR_API_KEY?.trim();
  const headers: Record<string, string> = {};
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const res = await typedFetch(url, { expectJson: true, timeoutMs: 8000, headers, signal });
  if (res.outcome === "not_found") {
    return {
      data: {
        email: clean,
        outcome: "not_found",
        authenticated: Boolean(apiKey),
      },
      sourceUrl: `https://gravatar.com/${hash}`,
    };
  }
  if (res.outcome !== "found" || !res.json || typeof res.json !== "object") {
    return {
      data: {
        email: clean,
        outcome: "unknown",
        reason: res.reason || "error",
        statusCode: res.statusCode,
        error: res.error || "Gravatar v3 lookup failed.",
        authenticated: Boolean(apiKey),
      },
      sourceUrl: `https://gravatar.com/${hash}`,
    };
  }

  const p = res.json;
  const verifiedAccounts = Array.isArray(p.verified_accounts)
    ? p.verified_accounts
        .filter((a: any) => !a?.is_hidden && a?.url)
        .map((a: any) => ({
          serviceType: a.service_type,
          serviceLabel: a.service_label,
          url: a.url,
        }))
    : [];
  const links = Array.isArray(p.links)
    ? p.links.map((l: any) => ({ label: l.label, url: l.url })).filter((l: any) => l.url)
    : [];

  return {
    data: {
      email: clean,
      outcome: "found",
      authenticated: Boolean(apiKey),
      displayName: p.display_name || undefined,
      preferredUsername: p.preferred_username || undefined,
      avatarUrl: p.avatar_url || undefined,
      currentLocation: p.location || undefined,
      aboutMe: p.description || undefined,
      profileUrl: p.profile_url || `https://gravatar.com/${hash}`,
      verifiedAccounts,
      links,
    },
    sourceUrl: p.profile_url || `https://gravatar.com/${hash}`,
  };
}

export async function toolUsernameScan(rawTarget: string, signal?: AbortSignal): Promise<{ data: Record<string, any> }> {
  const isEmailTarget = rawTarget.includes("@");
  const username = (isEmailTarget ? rawTarget.split("@")[0] : rawTarget).trim().replace(/^@/, "");
  if (!username) return { data: {} };

  const scan = await runSingleUsernameScan(username, signal);
  const manualChecks = MANUAL_CHECK_PLATFORMS.map((m) => ({
    platform: m.platform,
    searchUrl: m.searchUrl(rawTarget.trim(), username),
    label: "not checked automatically" as const,
    reason: m.reason,
  }));

  return {
    data: {
      username,
      targetWasEmail: isEmailTarget,
      ownershipNote: isEmailTarget
        ? "Possible matches only — derived from email local part; ownership is NOT verified."
        : undefined,
      platformsChecked: USERNAME_PLATFORMS.length,
      foundCount: scan.foundCount,
      notFoundCount: scan.notFoundCount,
      unknownCount: scan.unknownCount,
      accounts: scan.found,
      sourceOutcomes: scan.results,
      manualChecks,
    },
  };
}

export async function toolGithubIntel(rawTarget: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const isEmailTarget = rawTarget.includes("@");
  const username = (isEmailTarget ? rawTarget.split("@")[0] : rawTarget).trim().replace(/^@/, "");
  const enc = encodeURIComponent(username);
  const token = process.env.GITHUB_TOKEN?.trim();
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const profileUrl = `https://api.github.com/users/${enc}`;
  const res = await typedFetch(profileUrl, { expectJson: true, timeoutMs: 9000, headers, signal });
  if (res.outcome === "not_found") {
    return {
      data: { username, outcome: "not_found", targetWasEmail: isEmailTarget },
      sourceUrl: `https://github.com/${enc}`,
    };
  }
  if (res.outcome !== "found" || !res.json?.login) {
    return {
      data: {
        username,
        outcome: "unknown",
        reason: res.reason || "error",
        statusCode: res.statusCode,
        error: res.error || "GitHub lookup failed.",
        targetWasEmail: isEmailTarget,
      },
      sourceUrl: `https://github.com/${enc}`,
    };
  }

  const profile = res.json;
  const reposRes = await typedFetch(
    `https://api.github.com/users/${enc}/repos?sort=updated&per_page=8`,
    { expectJson: true, timeoutMs: 9000, headers, signal }
  );
  const repos = reposRes.outcome === "found" && Array.isArray(reposRes.json) ? reposRes.json : [];

  const topRepos = repos.map((r: any) => ({
    name: r.name,
    url: r.html_url,
    language: r.language,
    stars: r.stargazers_count,
    description: r.description?.slice(0, 140),
    updatedAt: r.updated_at,
  }));

  return {
    data: {
      outcome: "found",
      targetWasEmail: isEmailTarget,
      ownershipVerifiedFromEmail: false,
      ownershipNote: isEmailTarget
        ? "Possible match only — matched by local part before '@'. Use Email Identity Pipeline for commit/email proof."
        : undefined,
      login: profile.login,
      name: profile.name || undefined,
      avatarUrl: profile.avatar_url || undefined,
      bio: profile.bio || undefined,
      company: profile.company || undefined,
      location: profile.location || undefined,
      blog: profile.blog || undefined,
      twitterUsername: profile.twitter_username || undefined,
      publicRepos: profile.public_repos,
      followers: profile.followers,
      following: profile.following,
      createdAt: profile.created_at,
      profileUrl: profile.html_url,
      topRepos,
    },
    sourceUrl: profile.html_url,
  };
}

export function toolPhoneIntel(phone: string): { data: Record<string, any> } {
  const parsed = parsePhoneNumberFromString(phone.trim());
  if (!parsed) {
    return { data: { valid: false, number: phone, note: "Could not parse phone number. Include international country code (e.g. +14155550100)." } };
  }
  return {
    data: {
      valid: parsed.isValid(),
      possible: parsed.isPossible(),
      input: phone,
      e164: parsed.format("E.164"),
      international: parsed.formatInternational(),
      national: parsed.formatNational(),
      country: parsed.country || undefined,
      countryCallingCode: `+${parsed.countryCallingCode}`,
      lineType: parsed.getType() || "UNKNOWN",
      uri: parsed.getURI(),
    },
  };
}
