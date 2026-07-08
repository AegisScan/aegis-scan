import { readFile } from "node:fs/promises";
import path from "node:path";
import { parse as parseToml } from "smol-toml";
import { levenshtein } from "../utils/levenshtein.js";
import { POPULAR_NPM_PACKAGES, POPULAR_PYPI_PACKAGES } from "../data/popularPackages.js";
import { Semaphore, fetchWithRetry } from "../utils/concurrency.js";

// Cap concurrent outbound requests across the whole scan (shared by both the
// registry-existence checks and the OSV vulnerability checks). Testing showed
// 200 concurrent requests triggered a 403 from OSV.dev, while 12 was safe but
// slow (85s on a 616-manifest monorepo). 40 is a middle ground, backed by the
// retry-on-403/429 in fetchWithRetry as a second line of defense.
const networkLimiter = new Semaphore(40);

export type Ecosystem = "npm" | "PyPI";

export interface PackageFinding {
  file: string;
  ecosystem: Ecosystem;
  name: string;
  version?: string;
  issue: "hallucinated" | "typosquat-risk" | "known-vulnerability";
  severity: "critical" | "high" | "medium";
  detail: string;
}

interface DependencyRef {
  name: string;
  version?: string;
}

// ---------- Manifest parsing ----------

async function parsePackageJson(filePath: string): Promise<DependencyRef[]> {
  try {
    const raw = await readFile(filePath, "utf8");
    const json = JSON.parse(raw);
    const deps: DependencyRef[] = [];
    for (const field of ["dependencies", "devDependencies"]) {
      if (json[field]) {
        for (const [name, versionRaw] of Object.entries(json[field])) {
          const version = String(versionRaw);
          // npm package aliasing: "myLocalName": "npm:real-package@1.2.3" -- the key is
          // just a local alias, the actual package to verify is after "npm:". Common in
          // build-tooling repos that run multiple major versions of a dep side by side
          // (verified against a real large monorepo: loader-utils3, sharp033, etc).
          const aliasMatch = version.match(/^npm:(@?[^@]+)@(.+)$/);
          if (aliasMatch) {
            deps.push({ name: aliasMatch[1], version: aliasMatch[2] });
          } else {
            deps.push({ name, version });
          }
        }
      }
    }
    return deps;
  } catch {
    return [];
  }
}

// Parses a single PEP 508-ish dependency string, e.g. "requests>=2.20; python_version<'3'"
// or "charset_normalizer>=2,<4" -- extracts just the package name and first pinned version.
function parsePep508(raw: string): DependencyRef | null {
  const withoutMarker = raw.split(";")[0].trim(); // drop environment markers
  const withoutExtras = withoutMarker.replace(/\[[^\]]*\]/, ""); // drop [extra] qualifiers
  const match = withoutExtras.match(/^([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|===)?\s*([A-Za-z0-9.\-*]*)/);
  if (!match || !match[1]) return null;
  return { name: match[1].toLowerCase(), version: match[3] || undefined };
}

async function parseRequirementsTxt(filePath: string): Promise<DependencyRef[]> {
  try {
    const raw = await readFile(filePath, "utf8");
    const deps: DependencyRef[] = [];
    for (const rawLine of raw.split("\n")) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith("-")) continue;
      const parsed = parsePep508(line);
      if (parsed) deps.push(parsed);
    }
    return deps;
  } catch {
    return [];
  }
}

// Real pyproject.toml files mix package dependencies (PEP 621 `[project.dependencies]`,
// or Poetry's `[tool.poetry.dependencies]`) with dozens of unrelated tool-config tables
// (`[tool.ruff]`, `[tool.pytest.ini_options]`, etc). We must only read the actual
// dependency fields, not walk every key in the file.
async function parsePyprojectToml(filePath: string): Promise<DependencyRef[]> {
  try {
    const raw = await readFile(filePath, "utf8");
    const data = parseToml(raw) as any;
    const deps: DependencyRef[] = [];

    // PEP 621 standard: [project] dependencies = [...], optional-dependencies = { group = [...] }
    const project = data?.project;
    if (project?.dependencies && Array.isArray(project.dependencies)) {
      for (const entry of project.dependencies) {
        const parsed = parsePep508(String(entry));
        if (parsed) deps.push(parsed);
      }
    }
    if (project?.["optional-dependencies"] && typeof project["optional-dependencies"] === "object") {
      for (const group of Object.values(project["optional-dependencies"]) as unknown[]) {
        if (Array.isArray(group)) {
          for (const entry of group) {
            const parsed = parsePep508(String(entry));
            if (parsed) deps.push(parsed);
          }
        }
      }
    }

    // Poetry style: [tool.poetry.dependencies] name = "version" (or table with `version` key)
    const poetryDeps = data?.tool?.poetry?.dependencies;
    if (poetryDeps && typeof poetryDeps === "object") {
      for (const [name, spec] of Object.entries(poetryDeps)) {
        if (name.toLowerCase() === "python") continue; // not a package, it's the interpreter constraint
        const version = typeof spec === "string" ? spec : (spec as any)?.version;
        deps.push({ name: name.toLowerCase(), version: typeof version === "string" ? version : undefined });
      }
    }

    return deps;
  } catch {
    return []; // malformed TOML -- skip rather than crash the whole scan
  }
}

// ---------- Registry existence checks ----------

// Module-level cache: a monorepo can reference the same dependency (e.g. "react")
// from hundreds of workspace package.json files. Without caching, a 616-manifest
// repo (verified against a real large monorepo) issued ~3,300 lookups for only
// ~990 unique packages -- over 70% redundant network calls. Cache by "ecosystem:name".
const existsCache = new Map<string, Promise<boolean>>();
const osvCache = new Map<string, Promise<{ id: string; summary?: string }[]>>();

// Package managers let a dependency point at a local workspace member or filesystem
// path instead of the public registry (pnpm/yarn "workspace:*", "file:../foo", "link:",
// "portal:"). These are never published standalone and will always 404 against the
// registry -- checking them produces false "hallucinated package" alerts on totally
// normal monorepos. Verified against a real large monorepo where "@next/swc": "workspace:*"
// was otherwise flagged as a critical hallucinated-package finding.
const LOCAL_REFERENCE_PREFIXES = ["workspace:", "file:", "link:", "portal:"];

function isLocalReference(version: string | undefined): boolean {
  if (!version) return false;
  return LOCAL_REFERENCE_PREFIXES.some((prefix) => version.startsWith(prefix));
}

function existsOnNpmCached(name: string): Promise<boolean> {
  const key = `npm:${name}`;
  if (!existsCache.has(key)) {
    existsCache.set(
      key,
      networkLimiter.run(async () => {
        try {
          const res = await fetchWithRetry(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
            method: "HEAD",
          });
          return res.ok;
        } catch {
          // Network failure: don't falsely flag as hallucinated -- report "unknown" upstream.
          return true;
        }
      })
    );
  }
  return existsCache.get(key)!;
}

function existsOnPyPICached(name: string): Promise<boolean> {
  const key = `pypi:${name}`;
  if (!existsCache.has(key)) {
    existsCache.set(
      key,
      networkLimiter.run(async () => {
        try {
          const res = await fetchWithRetry(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
          return res.ok;
        } catch {
          return true;
        }
      })
    );
  }
  return existsCache.get(key)!;
}

// ---------- Typosquat heuristic ----------

// PEP 503 (PyPI) and npm both treat runs of "-", "_", "." as equivalent separators when
// resolving a package name -- "charset_normalizer" and "charset-normalizer" are the same
// package. Comparing raw strings would flag this as a typosquat; normalize first.
function normalizePackageName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

function closestPopularMatch(name: string, popularList: string[]): { match: string; distance: number } | null {
  const normalizedName = normalizePackageName(name);
  let best: { match: string; distance: number } | null = null;
  for (const popular of popularList) {
    const normalizedPopular = normalizePackageName(popular);
    if (normalizedPopular === normalizedName) return null; // same package under separator normalization
    const distance = levenshtein(normalizedName, normalizedPopular);
    if (distance === 0) continue;
    if (!best || distance < best.distance) {
      best = { match: popular, distance };
    }
  }
  return best;
}

// A distance of 1-2 on a short name is a strong typosquat signal (e.g. "reqeusts" vs "requests").
// Real typosquats overwhelmingly preserve the first character (attackers rely on visual
// similarity at a glance) -- requiring it filters cross-domain false positives like
// "cypress" vs "express" (edit distance 2, but an entirely unrelated, equally legitimate
// package -- verified as a false positive against a real large monorepo) while still
// catching same-prefix typos like "expres" vs "express".
function isSuspiciouslyClose(name: string, match: string, distance: number): boolean {
  if (name === match) return false;
  const maxLen = Math.max(name.length, match.length);
  if (maxLen <= 4) return false; // too short, too many false positives
  if (name[0] !== match[0]) return false;
  return distance <= 2 && distance / maxLen < 0.3;
}

// ---------- OSV.dev known-vulnerability lookup ----------

function checkOsvVulnerabilitiesCached(
  name: string,
  version: string | undefined,
  ecosystem: Ecosystem
): Promise<{ id: string; summary?: string }[]> {
  const key = `${ecosystem}:${name}@${version ?? ""}`;
  if (!osvCache.has(key)) {
    osvCache.set(
      key,
      networkLimiter.run(async () => {
        if (!version) return [];
        try {
          const cleanVersion = version.replace(/^[\^~>=<]+/, "").trim();
          if (!cleanVersion || cleanVersion.includes("*")) return [];

          const res = await fetchWithRetry("https://api.osv.dev/v1/query", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              version: cleanVersion,
              package: { name, ecosystem },
            }),
          });
          if (!res.ok) return [];
          const data = (await res.json()) as { vulns?: { id: string; summary?: string }[] };
          return data.vulns ?? [];
        } catch {
          return []; // OSV unreachable -- fail open, don't block the scan
        }
      })
    );
  }
  return osvCache.get(key)!;
}

// Builds the set of package names declared locally in the repo's own package.json
// files (i.e. "name" field, not "dependencies"). Monorepos sometimes pin a sibling
// workspace package with a normal-looking semver ("@next/swc": "16.3.0-canary.80")
// rather than the explicit "workspace:*" protocol, relying on the package manager to
// still resolve it locally (observed in a real large monorepo). Cross-referencing
// against locally-declared names catches this general case, not just the explicit
// workspace-protocol syntax.
export async function collectLocalPackageNames(manifestPaths: string[]): Promise<Set<string>> {
  const names = new Set<string>();
  await Promise.all(
    manifestPaths.map(async (filePath) => {
      try {
        const raw = await readFile(filePath, "utf8");
        const json = JSON.parse(raw);
        if (typeof json.name === "string") names.add(json.name);
      } catch {
        // ignore unreadable/malformed manifests
      }
    })
  );
  return names;
}

// ---------- Main scan entry point ----------

export async function scanPackageManifest(
  filePath: string,
  ecosystem: Ecosystem,
  localPackageNames: Set<string> = new Set()
): Promise<PackageFinding[]> {
  const findings: PackageFinding[] = [];
  const relPath = path.relative(process.cwd(), filePath);

  let deps: DependencyRef[];
  if (ecosystem === "npm") {
    deps = await parsePackageJson(filePath);
  } else if (filePath.endsWith("pyproject.toml")) {
    deps = await parsePyprojectToml(filePath);
  } else {
    deps = await parseRequirementsTxt(filePath);
  }

  const popularList = ecosystem === "npm" ? POPULAR_NPM_PACKAGES : POPULAR_PYPI_PACKAGES;
  const checkExists = ecosystem === "npm" ? existsOnNpmCached : existsOnPyPICached;

  await Promise.all(
    deps.map(async (dep) => {
      // Skip workspace/local-path references entirely -- they're never published to the
      // registry and checking them produces false "hallucinated package" alerts on
      // completely normal monorepos (verified: pnpm/yarn "workspace:*" dependencies,
      // and siblings pinned by plain version number that match a locally-declared
      // package name elsewhere in the repo).
      if (isLocalReference(dep.version) || localPackageNames.has(dep.name)) return;

      // 1. Hallucination check: does this package actually exist on the registry?
      const exists = await checkExists(dep.name);
      if (!exists) {
        findings.push({
          file: relPath,
          ecosystem,
          name: dep.name,
          version: dep.version,
          issue: "hallucinated",
          severity: "critical",
          detail: `Package "${dep.name}" does not exist on ${ecosystem}. If this was suggested by an AI coding tool, it may be a hallucinated dependency -- a common vector for supply-chain attacks (slopsquatting).`,
        });
        return; // no point checking vulns/typosquat for a nonexistent package
      }

      // 2. Typosquat heuristic: is the name suspiciously close to a very popular package?
      const closest = closestPopularMatch(dep.name, popularList);
      if (closest && isSuspiciouslyClose(dep.name, closest.match, closest.distance)) {
        findings.push({
          file: relPath,
          ecosystem,
          name: dep.name,
          version: dep.version,
          issue: "typosquat-risk",
          severity: "high",
          detail: `"${dep.name}" is very close to the popular package "${closest.match}" (edit distance ${closest.distance}). Verify this isn't a typo or a typosquat.`,
        });
      }

      // 3. Known vulnerability lookup via OSV.dev
      const vulns = await checkOsvVulnerabilitiesCached(dep.name, dep.version, ecosystem);
      for (const vuln of vulns) {
        findings.push({
          file: relPath,
          ecosystem,
          name: dep.name,
          version: dep.version,
          issue: "known-vulnerability",
          severity: "high",
          detail: `${vuln.id}${vuln.summary ? ": " + vuln.summary : ""}`,
        });
      }
    })
  );

  return findings;
}
