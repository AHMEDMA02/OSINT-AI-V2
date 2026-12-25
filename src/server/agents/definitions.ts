import type {
  AgentId,
  AgentSnapshot,
  AgentStatus,
  InvestigationTemplate,
} from "../../shared/types.js";

export const AGENT_DEFINITIONS: Array<Omit<AgentSnapshot, "status" | "currentTask" | "tasksCompleted" | "findingsProduced" | "durationMs" | "errors" | "warnings">> = [
  {
    id: "orchestrator",
    name: "Orchestrator Agent",
    role: "Mission planning & dynamic delegation",
    responsibilities: [
      "Safely parses targets and blocks prompt injection attempts",
      "Dynamically selects relevant agents and tools per target type and depth",
      "Coordinates parallel execution waves and prevents duplicate requests",
    ],
  },
  {
    id: "infrastructure",
    name: "Infrastructure Agent",
    role: "Domain, DNS, TLS, IP & routing recon",
    responsibilities: [
      "Maps DNS records, subdomains, WHOIS/RDAP ownership, and live TLS certificates",
      "Fingerprints HTTP servers, headers, technologies, and ASN routing",
      "Provides verified network anchors for threat and correlation agents",
    ],
  },
  {
    id: "social",
    name: "Social Intelligence Agent",
    role: "Usernames, handles & public profiles",
    responsibilities: [
      "Scans 24 public platforms using APIs and content verification",
      "Enriches developer footprints via the GitHub public REST API",
      "Cross-links handles across services to map digital presence",
    ],
  },
  {
    id: "email",
    name: "Email Intelligence Agent",
    role: "Mail infrastructure & exposure clues",
    responsibilities: [
      "Validates MX records, identifies mail providers, detects role/disposable domains",
      "Audits SPF and DMARC authentication policies",
      "Retrieves public Gravatar profiles and feeds breach hits to Threat Agent",
    ],
  },
  {
    id: "identity",
    name: "Identity Intelligence Agent",
    role: "Phone, metadata & visual identity clues",
    responsibilities: [
      "Validates international phone structure, region, and line type",
      "Extracts image EXIF metadata, GPS coordinates, and file hashes",
      "Coordinates NVIDIA Nemotron VL visual analysis for image investigations",
    ],
  },
  {
    id: "web",
    name: "Web Intelligence Agent",
    role: "Public references & archive history",
    responsibilities: [
      "Queries DuckDuckGo Instant Answer and Wikipedia public references",
      "Checks Wayback Machine historical capture timelines",
      "Reviews robots.txt and security.txt disclosure records",
    ],
  },
  {
    id: "threat",
    name: "Threat Intelligence Agent",
    role: "Exposures, CVEs & security posture",
    responsibilities: [
      "Assesses Shodan InternetDB open ports, CPEs, tags, and known CVEs",
      "Evaluates documented public email breach exposures",
      "Flags missing HSTS, CSP, SPF, and DMARC security controls",
    ],
  },
  {
    id: "correlation",
    name: "Data Correlation Agent",
    role: "Entity graph & cross-source links",
    responsibilities: [
      "Connects findings across agents into a traceable entity graph",
      "Highlights shared infrastructure, linked profiles, and pivot opportunities",
      "Uses Nemotron VL to synthesize cross-domain relationships",
    ],
  },
  {
    id: "verification",
    name: "Verification Agent",
    role: "Source auditing & contradiction checks",
    responsibilities: [
      "Classifies findings strictly as Verified, Inferred, or Unverified",
      "Flags contradictions or weak single-source indicators",
      "Calibrates final confidence scores from evidence reliability",
    ],
  },
  {
    id: "reporting",
    name: "Reporting Agent",
    role: "Structured intelligence dossier synthesis",
    responsibilities: [
      "Produces executive and technical intelligence reports via Nemotron VL",
      "Separates verified facts from inferences and unverified items",
      "Documents methodology, evidence references, risk rationale, and limitations",
    ],
  },
];

export function createInitialAgentSnapshots(): AgentSnapshot[] {
  return AGENT_DEFINITIONS.map((def) => ({
    ...def,
    status: "idle" as AgentStatus,
    currentTask: "Standby",
    tasksCompleted: 0,
    findingsProduced: 0,
    durationMs: 0,
    errors: [],
    warnings: [],
  }));
}

export const INVESTIGATION_TEMPLATES: InvestigationTemplate[] = [
  {
    id: "domain-recon",
    name: "Domain & Attack Surface",
    description: "Full DNS, subdomain discovery, RDAP ownership, TLS inspection, HTTP headers, Shodan InternetDB, and Wayback history.",
    targetTypes: ["domain"],
    depth: "deep",
    focusAgents: ["infrastructure", "web", "threat", "correlation", "verification", "reporting"],
    exampleTarget: "example.org",
  },
  {
    id: "ip-footprint",
    name: "IP Infrastructure Triage",
    description: "Geolocation, reverse DNS, RDAP allocation, BGP/ASN routing, and Shodan InternetDB port/CVE exposure check.",
    targetTypes: ["ip"],
    depth: "standard",
    focusAgents: ["infrastructure", "threat", "correlation", "verification", "reporting"],
    exampleTarget: "8.8.8.8",
  },
  {
    id: "email-exposure",
    name: "Email Exposure Audit",
    description: "Mail provider & SPF/DMARC validation, public breach lookup, Gravatar profile check, and derived username scan.",
    targetTypes: ["email"],
    depth: "standard",
    focusAgents: ["email", "social", "threat", "correlation", "verification", "reporting"],
    exampleTarget: "security@example.com",
  },
  {
    id: "username-osint",
    name: "Alias & Developer Profile",
    description: "24-platform username footprint scan, GitHub REST API repository analysis, and public web references.",
    targetTypes: ["username"],
    depth: "standard",
    focusAgents: ["social", "web", "identity", "correlation", "verification", "reporting"],
    exampleTarget: "torvalds",
  },
  {
    id: "image-forensics",
    name: "Image Metadata & VL Analysis",
    description: "EXIF/GPS/SHA-256 metadata extraction paired with NVIDIA Nemotron VL visual clue extraction.",
    targetTypes: ["image"],
    depth: "quick",
    focusAgents: ["identity", "correlation", "verification", "reporting"],
    exampleTarget: "Upload image file",
  },
  {
    id: "phone-check",
    name: "Phone Intelligence Check",
    description: "International E.164 normalization, country & calling code lookup, validity, and line-type identification.",
    targetTypes: ["phone"],
    depth: "quick",
    focusAgents: ["identity", "verification", "reporting"],
    exampleTarget: "+14155550100",
  },
];

export const AGENT_MAP = new Map<AgentId, typeof AGENT_DEFINITIONS[number]>(
  AGENT_DEFINITIONS.map((a) => [a.id, a])
);
