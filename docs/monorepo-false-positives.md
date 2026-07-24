# What a 30,000-file monorepo taught me about false positives

I built [soloshield](https://github.com/AegisScan/soloshield), a small, zero-account CLI that checks for hardcoded secrets and dependency-related supply-chain risk — including "slopsquatting," where an AI coding assistant invents a plausible-looking package name that doesn't actually exist, which attackers then register on the real registry to serve malware.

It worked fine on clean, well-known repos like Express and Flask. Then I pointed it at Next.js's actual monorepo — about 30,000 files, 616 separate package.json files — and it fell over in four distinct, instructive ways. This is what broke, and what actually fixed it.

## Bug 1: TOML config keys treated as package names

The first version parsed pyproject.toml with a naive line-by-line regex instead of a real TOML parser. That file format mixes actual dependencies with dozens of unrelated tool-config tables — [tool.ruff], [tool.pytest.ini_options], build backend settings. The naive parser read every key in the file as if it were a package name, so things like build-backend, testpaths, and quote-style all got flagged as "hallucinated packages."

Fix: a real TOML parser (smol-toml), reading only the actual PEP 621 [project.dependencies] and Poetry [tool.poetry.dependencies] fields.

## Bug 2: separator normalization

PyPI and npm both treat -, _, and . as equivalent in package names — charset_normalizer and charset-normalizer resolve to the same package. My typosquat heuristic compared raw strings, so it flagged the underscore variant as a typosquat of the hyphen one. Fixed by normalizing names before comparison.

## Bug 3: workspace-internal packages

This was the big one. Next.js's monorepo has internal packages like @next/swc that are referenced from other packages' package.json files but never published standalone to the public registry — they're resolved locally by the package manager. Checking registry.npmjs.org/@next%2Fswc genuinely returns a 404. My scanner took that 404 at face value and flagged it as a critical "hallucinated dependency."

The more interesting part: some of these were declared with the explicit workspace:* protocol (easy to detect and skip), but others were pinned with an ordinary-looking version number ("@next/swc": "16.3.0-canary.80") and only resolved locally because pnpm's workspace matching found a local package with that name. Detecting that case required cross-referencing every dependency name against the name field declared in every other package.json in the repo — not just checking for an explicit protocol string.

## Bug 4: npm's package-aliasing syntax

Less well known: npm lets you install a package under a local alias, e.g. "loader-utils3": "npm:loader-utils@3.1.3" — common in build-tooling repos that need multiple major versions of the same dependency side by side. My scanner was checking whether loader-utils3 (the alias) existed on the registry, rather than parsing out the real target (loader-utils). Every aliased dependency in the repo showed up as hallucinated.

## Bug 5 (found through load, not correctness): silent false negatives under concurrency

Once the false positives were fixed, I stress-tested performance — firing all the registry/vulnerability lookups concurrently rather than one at a time. At 200 simultaneous requests, OSV.dev returned a 403 on one of them. My scanner's design deliberately "fails open" on network errors — a registry that's unreachable shouldn't falsely flag a dependency as hallucinated. But that same fail-open behavior meant a throttled vulnerability check would silently report "no known vulnerabilities" instead of surfacing an error. Under load, the tool could have quietly missed a real, known CVE with no indication anything went wrong.

Fixed with a concurrency limiter (cap of 40 simultaneous requests) plus a retry with backoff on 429/403 responses — a case where "make it faster" and "make it correct" turned out to be the same fix.

## The net result

False positives on the stress-test repo went from 20+ (nearly all noise) down to 2 defensible ones — a fake package name inside the target repo's own test fixtures, and a fair "verify this isn't a typo" caution on a legitimately different, older package (mysql vs mysql2).

None of these bugs showed up on the smaller, cleaner repos I tested first. They only surfaced once I ran the tool against something genuinely large and structurally messy — which is exactly the kind of codebase a tool like this needs to survive contact with before anyone trusts its output.

---

soloshield is free, open source, and installable with npx soloshield . — no account required. Code and issues at github.com/AegisScan/soloshield.