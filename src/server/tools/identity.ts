import dns from "node:dns/promises";
import crypto from "node:crypto";
import { parsePhoneNumberFromString } from "libphonenumber-js";

const DISPOSABLE_DOMAINS = new Set([
  "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
  "throwawaymail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
  "getnada.com", "temp-mail.org", "dispostable.com", "fakeinbox.com",
]);

const ROLE_PREFIXES = new Set([
  "admin", "administrator", "support", "info", "contact", "sales",
  "help", "security", "abuse", "postmaster", "webmaster", "noreply", "no-reply", "billing",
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
  const url = `https://en.gravatar.com/${hash}.json`;
  const data = await fetchJson(url, 8000, {}, signal);
  const entry = data?.entry?.[0];
  if (!entry) return { data: {}, sourceUrl: `https://gravatar.com/${hash}` };

  return {
    data: {
      email: clean,
      displayName: entry.displayName || undefined,
      preferredUsername: entry.preferredUsername || undefined,
      currentLocation: entry.currentLocation || undefined,
      aboutMe: entry.aboutMe || undefined,
      profileUrl: entry.profileUrl || undefined,
      accounts: Array.isArray(entry.accounts)
        ? entry.accounts.map((a: any) => ({ shortname: a.shortname, username: a.username, url: a.url }))
        : [],
      urls: Array.isArray(entry.urls) ? entry.urls : [],
    },
    sourceUrl: entry.profileUrl || `https://gravatar.com/${hash}`,
  };
}

interface PlatformCheck {
  platform: string;
  url: (u: string) => string;
  profileUrl: (u: string) => string;
  mode: "json_exists" | "html";
  notFound?: string[];
  extract?: (body: any, u: string) => boolean;
}

const PLATFORMS: PlatformCheck[] = [
  { platform: "github", url: (u) => `https://api.github.com/users/${u}`, profileUrl: (u) => `https://github.com/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.login) },
  { platform: "gitlab", url: (u) => `https://gitlab.com/api/v4/users?username=${u}`, profileUrl: (u) => `https://gitlab.com/${u}`, mode: "json_exists", extract: (j) => Array.isArray(j) && j.length > 0 },
  { platform: "reddit", url: (u) => `https://www.reddit.com/user/${u}/about.json`, profileUrl: (u) => `https://www.reddit.com/user/${u}/`, mode: "json_exists", extract: (j) => Boolean(j?.data?.name) },
  { platform: "keybase", url: (u) => `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${u}`, profileUrl: (u) => `https://keybase.io/${u}`, mode: "json_exists", extract: (j) => Array.isArray(j?.them) && j.them.some((t: any) => Boolean(t?.basics?.username)) },
  { platform: "chess.com", url: (u) => `https://api.chess.com/pub/player/${u.toLowerCase()}`, profileUrl: (u) => `https://www.chess.com/member/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.username) },
  { platform: "lichess", url: (u) => `https://lichess.org/api/user/${u}`, profileUrl: (u) => `https://lichess.org/@/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.id && !j?.error) },
  { platform: "dev.to", url: (u) => `https://dev.to/api/users/by_username?url=${u}`, profileUrl: (u) => `https://dev.to/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.username) },
  { platform: "hackernews", url: (u) => `https://hacker-news.firebaseio.com/v0/user/${u}.json`, profileUrl: (u) => `https://news.ycombinator.com/user?id=${u}`, mode: "json_exists", extract: (j) => Boolean(j?.id) },
  { platform: "dockerhub", url: (u) => `https://hub.docker.com/v2/users/${u}/`, profileUrl: (u) => `https://hub.docker.com/u/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.username) },
  { platform: "pypi", url: (u) => `https://pypi.org/user/${u}/`, profileUrl: (u) => `https://pypi.org/user/${u}/`, mode: "html", notFound: ["page not found", "404"] },
  { platform: "npm", url: (u) => `https://www.npmjs.com/~${u}`, profileUrl: (u) => `https://www.npmjs.com/~${u}`, mode: "html", notFound: ["not found", "404"] },
  { platform: "medium", url: (u) => `https://medium.com/@${u}`, profileUrl: (u) => `https://medium.com/@${u}`, mode: "html", notFound: ["page not found", "404"] },
  { platform: "hackerrank", url: (u) => `https://www.hackerrank.com/profile/${u}`, profileUrl: (u) => `https://www.hackerrank.com/profile/${u}`, mode: "html", notFound: ["something went wrong", "404"] },
  { platform: "leetcode", url: (u) => `https://leetcode.com/u/${u}/`, profileUrl: (u) => `https://leetcode.com/u/${u}/`, mode: "html", notFound: ["page not found", "404"] },
  { platform: "replit", url: (u) => `https://replit.com/@${u}`, profileUrl: (u) => `https://replit.com/@${u}`, mode: "html", notFound: ["repl not found", "404"] },
  { platform: "steam", url: (u) => `https://steamcommunity.com/id/${u}`, profileUrl: (u) => `https://steamcommunity.com/id/${u}`, mode: "html", notFound: ["specified profile could not be found"] },
  { platform: "linktree", url: (u) => `https://linktr.ee/${u}`, profileUrl: (u) => `https://linktr.ee/${u}`, mode: "html", notFound: ["page isn't available", "page isn’t available"] },
  { platform: "letterboxd", url: (u) => `https://letterboxd.com/${u}/`, profileUrl: (u) => `https://letterboxd.com/${u}/`, mode: "html", notFound: ["can't find the page"] },
  { platform: "codepen", url: (u) => `https://codepen.io/${u}`, profileUrl: (u) => `https://codepen.io/${u}`, mode: "html", notFound: ["404"] },
  { platform: "behance", url: (u) => `https://www.behance.net/${u}`, profileUrl: (u) => `https://www.behance.net/${u}`, mode: "html", notFound: ["page not found", "404"] },
  { platform: "mastodon.social", url: (u) => `https://mastodon.social/api/v1/accounts/lookup?acct=${u}`, profileUrl: (u) => `https://mastodon.social/@${u}`, mode: "json_exists", extract: (j) => Boolean(j?.acct) },
  { platform: "bluesky", url: (u) => `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${u}.bsky.social`, profileUrl: (u) => `https://bsky.app/profile/${u}.bsky.social`, mode: "json_exists", extract: (j) => Boolean(j?.did) },
  { platform: "huggingface", url: (u) => `https://huggingface.co/api/users/${u}/overview`, profileUrl: (u) => `https://huggingface.co/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.user || j?.name) },
  { platform: "crates.io", url: (u) => `https://crates.io/api/v1/users/${u}`, profileUrl: (u) => `https://crates.io/users/${u}`, mode: "json_exists", extract: (j) => Boolean(j?.user?.login) },
];

export async function toolUsernameScan(rawTarget: string, signal?: AbortSignal): Promise<{ data: Record<string, any> }> {
  const username = (rawTarget.includes("@") ? rawTarget.split("@")[0] : rawTarget).trim().replace(/^@/, "");
  if (!username) return { data: {} };
  const enc = encodeURIComponent(username);
  const found: Array<{ platform: string; url: string; method: string }> = [];

  await Promise.all(
    PLATFORMS.map(async (p) => {
      try {
        const combined = signal && typeof AbortSignal.any === "function"
          ? AbortSignal.any([AbortSignal.timeout(6500), signal])
          : AbortSignal.timeout(6500);
        const res = await fetch(p.url(enc), {
          headers: {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
            Accept: p.mode === "json_exists" ? "application/json" : "text/html",
          },
          redirect: "follow",
          signal: combined,
        });
        if (res.status !== 200) return;

        if (p.mode === "json_exists") {
          const json = await res.json().catch(() => null);
          if (json && p.extract?.(json, username)) {
            found.push({ platform: p.platform, url: p.profileUrl(enc), method: "public_api" });
          }
        } else {
          const text = (await res.text()).slice(0, 60000).toLowerCase();
          if (p.notFound?.some((nf) => text.includes(nf))) return;
          if (!text.includes(username.toLowerCase())) return;
          found.push({ platform: p.platform, url: p.profileUrl(enc), method: "http_profile" });
        }
      } catch {
        // ignore network timeout
      }
    })
  );

  found.sort((a, b) => a.platform.localeCompare(b.platform));
  return {
    data: {
      username,
      platformsChecked: PLATFORMS.length,
      foundCount: found.length,
      accounts: found,
    },
  };
}

export async function toolGithubIntel(rawTarget: string, signal?: AbortSignal): Promise<{ data: Record<string, any>; sourceUrl?: string }> {
  const username = (rawTarget.includes("@") ? rawTarget.split("@")[0] : rawTarget).trim().replace(/^@/, "");
  const enc = encodeURIComponent(username);
  const profileUrl = `https://api.github.com/users/${enc}`;
  const profile = await fetchJson(profileUrl, 9000, { Accept: "application/vnd.github+json" }, signal);
  if (!profile?.login) return { data: {}, sourceUrl: `https://github.com/${enc}` };

  const repos = await fetchJson(
    `https://api.github.com/users/${enc}/repos?sort=updated&per_page=8`,
    9000,
    { Accept: "application/vnd.github+json" },
    signal
  );

  const topRepos = Array.isArray(repos)
    ? repos.map((r: any) => ({
        name: r.name,
        url: r.html_url,
        language: r.language,
        stars: r.stargazers_count,
        description: r.description?.slice(0, 140),
        updatedAt: r.updated_at,
      }))
    : [];

  return {
    data: {
      login: profile.login,
      name: profile.name || undefined,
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
