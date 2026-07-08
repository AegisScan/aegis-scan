import fg from "fast-glob";
import { readFile } from "node:fs/promises";
import path from "node:path";
import ignoreFactory from "ignore";

const DEFAULT_IGNORE = [
  "**/node_modules/**",
  "**/.git/**",
  "**/dist/**",
  "**/build/**",
  "**/.next/**",
  "**/venv/**",
  "**/.venv/**",
  "**/__pycache__/**",
  "**/*.min.js",
  "**/*.lock",
  "**/coverage/**",
];

// Text-ish extensions worth scanning for secrets. Binary files are skipped.
const SCANNABLE_EXT = [
  "js", "jsx", "ts", "tsx", "mjs", "cjs",
  "py", "rb", "go", "java", "kt", "rs", "php", "cs",
  "json", "yml", "yaml", "toml", "ini", "env", "cfg", "conf",
  "sh", "bash", "zsh", "ps1",
  "md", "txt", "html", "xml",
];

// Loads the repo's own .gitignore (if present) so we respect the same exclusions
// the user has already decided matter -- vendored code, generated files, local
// scratch directories, etc. Falls back silently if there's no .gitignore.
async function loadGitignoreMatcher(rootDir: string) {
  const ig = ignoreFactory();
  try {
    const content = await readFile(path.join(rootDir, ".gitignore"), "utf8");
    ig.add(content);
  } catch {
    // no .gitignore -- that's fine, just use DEFAULT_IGNORE
  }
  return ig;
}

function applyGitignore(files: string[], rootDir: string, ig: ReturnType<typeof ignoreFactory>): string[] {
  return files.filter((absPath) => {
    const rel = path.relative(rootDir, absPath);
    // the `ignore` package expects posix-style relative paths and rejects paths starting with ../
    if (rel.startsWith("..")) return true;
    return !ig.ignores(rel.split(path.sep).join("/"));
  });
}

export async function listScannableFiles(rootDir: string): Promise<string[]> {
  const patterns = [
    `**/*.{${SCANNABLE_EXT.join(",")}}`,
    "**/.env*", // dotfiles aren't matched by the extension glob above
  ];

  const files = await fg(patterns, {
    cwd: rootDir,
    ignore: DEFAULT_IGNORE,
    dot: true,
    absolute: true,
    onlyFiles: true,
    followSymbolicLinks: false,
  });

  const ig = await loadGitignoreMatcher(rootDir);
  return applyGitignore(files, rootDir, ig);
}

export async function findManifestFiles(rootDir: string): Promise<{
  npm: string[];
  python: string[];
}> {
  const ig = await loadGitignoreMatcher(rootDir);

  const npm = await fg(["**/package.json"], {
    cwd: rootDir,
    ignore: DEFAULT_IGNORE,
    absolute: true,
    onlyFiles: true,
  });

  const python = await fg(["**/requirements*.txt", "**/pyproject.toml"], {
    cwd: rootDir,
    ignore: DEFAULT_IGNORE,
    absolute: true,
    onlyFiles: true,
  });

  return {
    npm: applyGitignore(npm, rootDir, ig),
    python: applyGitignore(python, rootDir, ig),
  };
}
