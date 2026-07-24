import { readFile } from "node:fs/promises";
import path from "node:path";

export interface SoloShieldConfig {
  // File/path globs to skip entirely (in addition to .gitignore and built-in ignores).
  ignorePaths?: string[];
  // Specific findings to suppress, e.g. a known-safe test fixture that trips the entropy check.
  // Matched against "file:line" for secrets, or "ecosystem:name" for package findings.
  allow?: string[];
}

const DEFAULT_CONFIG: SoloShieldConfig = {
  ignorePaths: [],
  allow: [],
};

export async function loadConfig(rootDir: string): Promise<SoloShieldConfig> {
  const configPath = path.join(rootDir, ".aegisrc.json");
  try {
    const raw = await readFile(configPath, "utf8");
    const parsed = JSON.parse(raw);
    return { ...DEFAULT_CONFIG, ...parsed };
  } catch {
    return DEFAULT_CONFIG; // no config file, or it's malformed -- fall back to defaults quietly
  }
}

export function isAllowed(config: SoloShieldConfig, key: string): boolean {
  return (config.allow ?? []).includes(key);
}
