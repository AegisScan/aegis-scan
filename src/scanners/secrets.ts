import { readFile } from "node:fs/promises";
import path from "node:path";

export interface SecretFinding {
  file: string;
  line: number;
  rule: string;
  severity: "critical" | "high" | "medium";
  snippet: string;
}

interface Rule {
  name: string;
  severity: SecretFinding["severity"];
  regex: RegExp;
}

// Each regex should have a single capture group or match the whole secret directly.
const RULES: Rule[] = [
  { name: "AWS Access Key ID", severity: "critical", regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { name: "AWS Secret Access Key (assignment)", severity: "critical", regex: /aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9\/+=]{40})["']?/gi },
  { name: "GitHub Token", severity: "critical", regex: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/g },
  { name: "Slack Token", severity: "high", regex: /\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b/g },
  { name: "Stripe Secret Key", severity: "critical", regex: /\b(sk_live_[A-Za-z0-9]{24,})\b/g },
  { name: "Generic Private Key Block", severity: "critical", regex: /-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { name: "Google API Key", severity: "high", regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g },
  { name: "Generic API Key Assignment", severity: "medium", regex: /(?:api[_-]?key|apikey|secret|token|password|passwd|pwd)\s*[:=]\s*["']([A-Za-z0-9_\-\/+=]{16,64})["']/gi },
  { name: "Slack Webhook URL", severity: "high", regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/]+/g },
  { name: "JWT-like Token", severity: "medium", regex: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g },
];

// Words that indicate a value is almost certainly a placeholder, not a real secret.
const PLACEHOLDER_HINTS = [
  "example", "placeholder", "your_", "changeme", "xxxx", "0000",
  "test", "dummy", "sample", "<", "insert_", "redacted", "fake",
];

function looksLikePlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_HINTS.some((hint) => lower.includes(hint));
}

function shannonEntropy(str: string): number {
  const freq: Record<string, number> = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let entropy = 0;
  for (const ch in freq) {
    const p = freq[ch] / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export async function scanFileForSecrets(filePath: string): Promise<SecretFinding[]> {
  const findings: SecretFinding[] = [];
  let content: string;

  try {
    content = await readFile(filePath, "utf8");
  } catch {
    return findings; // binary or unreadable file, skip silently
  }

  const lines = content.split("\n");

  lines.forEach((line, idx) => {
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(line)) !== null) {
        const captured = match[1] ?? match[0];

        if (looksLikePlaceholder(captured)) continue;

        // For the "generic" catch-all rule, require higher entropy to cut false positives.
        if (rule.name.startsWith("Generic API Key") && shannonEntropy(captured) < 3.0) continue;

        findings.push({
          file: path.relative(process.cwd(), filePath),
          line: idx + 1,
          rule: rule.name,
          severity: rule.severity,
          snippet: line.trim().slice(0, 120),
        });
      }
    }
  });

  return findings;
}
