#!/usr/bin/env node
import { Command } from "commander";
import chalk from "chalk";
import { listScannableFiles, findManifestFiles } from "./utils/fileWalker.js";
import { scanFileForSecrets, SecretFinding } from "./scanners/secrets.js";
import { scanPackageManifest, collectLocalPackageNames, PackageFinding } from "./scanners/packages.js";
import { loadConfig, isAllowed } from "./utils/config.js";

const program = new Command();

program
  .name("aegis-scan")
  .description(
    "Local, offline-first security scanner: hardcoded secrets, vulnerable dependencies, and AI-hallucinated/typosquatted packages. No account, no cloud upload."
  )
  .version("0.1.0")
  .argument("[dir]", "directory to scan", ".")
  .option("--no-deps", "skip dependency/registry checks (fully offline mode)")
  .option("--json", "output findings as JSON instead of human-readable text")
  .option(
    "--fail-on <severity>",
    "minimum severity that causes a non-zero exit code: critical | high | medium",
    "high"
  )
  .action(async (dir: string, options) => {
    const severityRank = { medium: 1, high: 2, critical: 3 } as const;
    const failThreshold = severityRank[options.failOn as keyof typeof severityRank] ?? 2;

    if (!options.json) {
      console.log(chalk.bold(`\n🛡  aegis-scan v0.1.0 — scanning ${dir}\n`));
    }

    const config = await loadConfig(dir);

    // ---- 1. Secrets scan ----
    const files = await listScannableFiles(dir);
    const secretResults: SecretFinding[][] = await Promise.all(
      files.map((f) => scanFileForSecrets(f))
    );
    const secretFindings = secretResults
      .flat()
      .filter((f) => !isAllowed(config, `${f.file}:${f.line}`));

    // ---- 2. Dependency scan (skippable for fully offline runs) ----
    let packageFindings: PackageFinding[] = [];
    if (options.deps !== false) {
      const manifests = await findManifestFiles(dir);
      const localPackageNames = await collectLocalPackageNames(manifests.npm);
      const npmResults = await Promise.all(
        manifests.npm.map((f) => scanPackageManifest(f, "npm", localPackageNames))
      );
      const pyResults = await Promise.all(
        manifests.python.map((f) => scanPackageManifest(f, "PyPI"))
      );
      packageFindings = [...npmResults.flat(), ...pyResults.flat()].filter(
        (f) => !isAllowed(config, `${f.ecosystem}:${f.name}`)
      );
    }

    const totalFindings = secretFindings.length + packageFindings.length;
    const highestSeverityHit = Math.max(
      0,
      ...secretFindings.map((f) => severityRank[f.severity]),
      ...packageFindings.map((f) => severityRank[f.severity])
    );

    if (options.json) {
      console.log(
        JSON.stringify({ secrets: secretFindings, packages: packageFindings }, null, 2)
      );
    } else {
      printHumanReport(secretFindings, packageFindings);
    }

    if (totalFindings === 0) {
      if (!options.json) console.log(chalk.green("✔ No issues found.\n"));
      process.exit(0);
    }

    process.exit(highestSeverityHit >= failThreshold ? 1 : 0);
  });

function severityColor(sev: string) {
  if (sev === "critical") return chalk.bgRed.white.bold(" CRITICAL ");
  if (sev === "high") return chalk.red.bold(" HIGH ");
  return chalk.yellow.bold(" MEDIUM ");
}

function printHumanReport(secrets: SecretFinding[], packages: PackageFinding[]) {
  if (secrets.length > 0) {
    console.log(chalk.bold.underline("\nSecrets & Credentials\n"));
    for (const f of secrets) {
      console.log(`${severityColor(f.severity)} ${chalk.cyan(f.file)}:${f.line}  [${f.rule}]`);
      console.log(`   ${chalk.dim(f.snippet)}\n`);
    }
  }

  if (packages.length > 0) {
    console.log(chalk.bold.underline("\nDependencies\n"));
    for (const f of packages) {
      console.log(
        `${severityColor(f.severity)} ${chalk.cyan(f.file)}  ${f.ecosystem}:${f.name}${
          f.version ? "@" + f.version : ""
        }  [${f.issue}]`
      );
      console.log(`   ${chalk.dim(f.detail)}\n`);
    }
  }

  const critical =
    secrets.filter((f) => f.severity === "critical").length +
    packages.filter((f) => f.severity === "critical").length;
  const high =
    secrets.filter((f) => f.severity === "high").length +
    packages.filter((f) => f.severity === "high").length;
  const medium =
    secrets.filter((f) => f.severity === "medium").length +
    packages.filter((f) => f.severity === "medium").length;

  console.log(chalk.bold("Summary:"), chalk.red(`${critical} critical`), "·", chalk.yellow(`${high} high`), "·", chalk.gray(`${medium} medium`), "\n");
}

program.parseAsync(process.argv);
