# InstallLens

![InstallLens logo](docs/logo.svg)

**See what an installation script might change before you run it.**

InstallLens is an offline, read-only static review tool. It turns recognizable commands into an evidence-linked map of possible privileges, network access, execution, persistence, filesystem, registry, security and package changes. A shared-literal-target graph connects earlier downloads to later execution candidates; it is textual correlation, not proof of data flow.

## Start on Windows, macOS or Linux

1. Download or clone the repository, extract it if necessary.
2. Open `index.html` in a modern browser. No server or installation required.
3. Choose a local script or paste text; click **Analyze script**. Try **Load example** for a synthetic demonstration.
4. Filter findings, inspect evidence and review possible chains. Export a summary without literal source text or paths.

The interface never runs the input, loads remote links, or uploads anything. It uses local files and memory only. The summary removes raw source, filenames, paths and URL literals; it still contains structural information and must be reviewed before sharing.

## Formats and scope

- PowerShell (.ps1, .psm1), Windows CMD (.cmd, .bat), shell (.sh, .bash).
- UTF-8 and BOM-marked UTF-16; scripts up to 1 MiB. Overlong logical lines and excessive findings mark the review incomplete.
- EXE/MSI: reads only the first eight bytes and file size. Provides a **header identification only**, not a binary analyzer, signature checker or malware detector.
- The engine uses deterministic heuristics; aliases, quotes, comments, dynamic values, branch conditions, scripts generated at runtime, indirect calls, and obfuscation can cause false positives and negatives. No command is executed. A result with no findings is **not** proof of safety.

## CLI

Requires Node.js 20 or newer; no runtime dependencies.

```bash
node src/cli.js examples/installer.ps1
node src/cli.js examples/installer.ps1 --details
node src/cli.js examples/installer.ps1 --fail-high
npm test
```

Default output is a privacy-conscious structural JSON summary. `--details` includes source evidence and literal targets, which may contain sensitive data; use locally. Exit code 1 with `--fail-high` means a high-review marker or an incomplete script review, not a confirmed vulnerability. Exit 2 means invalid input. Binary inspection does not support a safety gate.

## Related tools

[PowerShell ScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) performs static quality checks. InstallLens focuses instead on approachable cross-script effect categories, source-evidence inspection, explicit uncertainty, possible shared-target chains, and a local summary export. It is not a replacement for professional malware analysis or security tools.

## GitHub Action

Use the action to review a **trusted path** containing an unexecuted script. Only structural findings are written to the job log. Keep checkout permissions minimal and pin actions to reviewed commit SHAs in production.

```yaml
name: Review installer
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - uses: skysheri/InstallLens@v1.0.0
        with:
          script: scripts/install.ps1
```

See [SECURITY.md](SECURITY.md). MIT license.
