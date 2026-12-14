# EUProvGuard

EU-compliant Software Bill of Materials (SBOM) generator with Qualified Electronic Signature (QES) support.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8)](go.mod)

**Note on CRA Annex I:** EUProvGuard provides the technical artifacts required for compliance (SBOM generation and disclosure of known vulnerabilities). The manufacturer remains legally responsible for establishing a **Coordinated Vulnerability Disclosure (CVD) policy** and the actual delivery of security updates.

## Quick Start

### Build

```bash
make build

# Cross-compile for all platforms
make build-all
```

### Generate SBOM

```bash
# Scan a Go project and generate CycloneDX 1.6 SBOM
./dist/euprovguard -path /path/to/project -output sbom.json

# Sign with RSA-4096 key
./dist/euprovguard -path /path/to/project -output sbom.json \
    -sign -key /path/to/private.pem

# Sign + timestamp via Aruba TSA (eIDAS Article 26)
./dist/euprovguard -path /path/to/project -output sbom.json \
    -sign -key /path/to/private.pem \
    -tsa https://tsa.aruba.it/tsa

# Generate full compliance reports
./dist/euprovguard -path /path/to/project \
    -report report.html -text-report report.txt

# Verify signed SBOM
./dist/euprovguard -verify -input sbom.json.signed -pubkey /path/to/public.pem
```

### Flags

| Flag             | Default      | Description                                          |
|------------------|--------------|------------------------------------------------------|
| `-path`          | `.`          | Project root to scan                                 |
| `-output`        | `sbom.json`  | SBOM output file                                     |
| `-name`          | `(dir name)` | Override project name in SBOM                        |
| `-version-tag`   | `0.0.0`      | Project version                                      |
| `-sign`          | `false`      | Sign SBOM (QES if backed by QSCD + Qual. Cert)       |
| `-key`           | ``           | Path to private key (PEM)                            |
| `-pubkey`        | ``           | Path to public key (PEM)                             |
| `-tsa`           | ``           | TSA endpoint URL (RFC 3161)                          |
| `-report`        | ``           | HTML compliance report path                          |
| `-text-report`   | ``           | Plain-text report path                               |
| `-bundle`        | ``           | Base path for all report formats (.html, .txt)       |
| `-sast`          | `true`       | Enable native SAST engine and OWASP CRS deployment hints |
| `-fail-on-findings` | `false` | Exit 1 on open CVE/SAST findings or an incomplete scan |
| `-baseline`      | ``           | File of accepted SAST findings (default: `.euprovguard-baseline.json`) |
| `-verify`        | `false`      | Verify mode (requires `-input`, `-pubkey`)           |
| `-input`         | ``           | Signed SBOM to verify                                |
| `-workers`       | `4`          | Parallel scanner workers                             |
| `-version`       |              | Print version and exit                               |

## Use as a library

The whole pipeline is importable, so a build tool can produce the same SBOM and
the same findings in process, without locating, versioning and trusting a
separate binary.

```go
import "github.com/fabricatorsltd/euprovguard/pkg/engine"

result, err := engine.Run(ctx, engine.Options{
    Path:           "./",
    ProjectName:    "my-service",
    ProjectVersion: "1.4.0",
    ToolVersion:    "my-tool/2.1",
})
if err != nil {
    return err
}

if !result.Clean() {
    // result.Vulnerabilities, result.SAST and result.Degraded say what happened.
}
// result.Hints holds the deployment hints, which Clean does not count.
```

`Result.Clean()` is the check to gate a build on, and it is deliberately stricter
than counting findings. Vulnerability matching, the CWE catalogue and the OWASP
rule set all need the network, and a scan that could not reach them reports zero
findings for a reason that is not "nothing is wrong". Those cases land in
`Result.Degraded`, so an incomplete scan cannot be mistaken for a clean one.

`Options.Offline` skips every network step and always marks the result degraded.
`Options.Logf` and `Options.Warnf` receive progress and degradation as they
happen; the CLI wires them to its own output.

Writing files is left to the caller: `sbom.WriteJSON` and the `report` package
take the document from `Result.BOM`. `report.WriteHTMLReport` and
`report.WriteTextReportData` render the same `report.ReportData`.

## Supported Ecosystems

| Language  | Manifests                                                                                 | PURL Type                        |
|-----------|-------------------------------------------------------------------------------------------|----------------------------------|
| Go        | `go.mod`                                                                                  | `pkg:golang`                     |
| Rust      | `Cargo.toml`, `Cargo.lock`                                                                | `pkg:cargo`                      |
| Node.js   | `package.json`, `package-lock.json`, `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` (v5 to v9), workspaces | `pkg:npm`         |
| Python    | `requirements.txt`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pyproject.toml` | `pkg:pypi`                       |
| C# / .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, `*.sln`, `*.slnx`, `Directory.Packages.props`, `packages.config`, `packages.lock.json` | `pkg:nuget` |
| C / C++   | `vcpkg.json`, `vcpkg-lock.json`, `conanfile.txt`, `conan.lock`                            | `pkg:conan`, `pkg:generic/vcpkg` |

Transitive dependencies are resolved from lockfiles where available (CRA Art. 13 Annex I - full supply
chain visibility).

Workspace members declared by the `workspaces` field of `package.json` or by
`pnpm-workspace.yaml` are scanned too. A dependency on a member (`workspace:`,
`file:`, `link:`) is the project's own code: it gets the member's version and is
not matched against public advisories.

A .NET solution keeps its projects in subdirectories: the projects of every
`.sln` and `.slnx` in the root are scanned, each with the `packages.lock.json`
beside it. With Central Package Management a `PackageReference` carries no
version; it comes from the nearest `Directory.Packages.props` above the project,
including nested files that import the one above them, `VersionOverride`, and
`GlobalPackageReference` items.

### Version resolution

A manifest declares a requirement; a lock file records what satisfies it. For
every package a lock file resolves, the lock file wins: the manifest entry is
dropped, and its claim that the package is a direct dependency passes on to the
locked version.

A version is matched against advisories only when it is exact. A range such as
`^5.0.0` or `>=2.28` is not reduced to its floor, because the floor is not what
is installed. Without a lock file to resolve it, the component stays in the SBOM
with no version, the declared range in `euprovguard:version:constraint` and
`euprovguard:version:resolved=false`, and the scan is marked incomplete. A
component never reaches OSV without a version, since OSV would return every
advisory of the package.

Each component records where its version comes from in
`euprovguard:version:source` (`lockfile` or `manifest`); a package of the project
itself carries `euprovguard:component:local=true`.

### Incomplete scans

A scan is incomplete when a manifest could not be read, no manifest was
recognised, a version could not be resolved, a vulnerability database could not
be queried, or the scan ran offline. Each reason is recorded in
`Result.Degraded` and, as `euprovguard:scan:degraded`, in the SBOM metadata
properties. The reports list them, and the CRA checklist does not pass
"Top-level components identified" or "Known vulnerability disclosure" for a scan
that cannot support the claim.

## Native SAST & Proprietary Code

EUProvGuard includes an **optimized native SAST engine** designed for performance on large codebases. 
Unlike generic scanners, it uses a selective scanning logic that ignores build artifacts, binary data, and 
heavy dependency folders (node_modules, venv, target, etc.).

It integrates directly with:
- **MITRE CWE:** Findings are mapped to the Common Weakness Enumeration for CRA technical documentation.
- **OWASP Core Rule Set (CRS):** Dynamically fetched, and used for configuration and deployment hints only.

### Configuration and deployment hints

CRS describes hostile HTTP traffic, not source code, so it is not used as SAST.
Its detection rules (paranoia level 1, rules on request and response content)
run on configuration and deployment files: `.conf`, `.config`, `.cfg`, `.ini`,
`.yaml`, `.yml`, `.toml`, `.properties`, `.tf`, `.hcl`, `Dockerfile`,
`Containerfile`, `Caddyfile` and `.htaccess`, package manager files excepted. A
match, such as a path traversal sequence in a proxy rule, is a hint for a
reviewer. Hints are listed apart in the reports with their rule, CWE and
message; they are not vulnerabilities, are not written to the SBOM, and do not
make `-fail-on-findings` fail.

Each finding in the SBOM names its rule, file and line in `properties`
(`euprovguard:sast:rule`, `euprovguard:sast:file`, `euprovguard:sast:line`), with the
file relative to the project root.

### Accepting a finding

A finding that has been reviewed and accepted can be suppressed with a comment on its
line, or on a comment line right above it:

```c
strcpy(buffer, "fixed"); // euprovguard:ignore MEM-001 the buffer holds 64 bytes
```

The rule may be a comma separated list, or `all`. The text after it is the reason.

Findings can also be accepted in `.euprovguard-baseline.json` at the project root, or in
the file `-baseline` names. An entry matches the rule, the file and the trimmed text of
the line, so it keeps matching when other lines of the file move:

```json
{
  "sast": [
    {
      "rule": "MEM-001",
      "file": "src/crt/string.c",
      "line": "strcpy(to + strlen(to), from);",
      "reason": "strcat has the same unbounded contract as the function it implements."
    }
  ]
}
```

Every entry needs a rule, a project-relative file, line text and a reason. Unused
entries produce a warning. Accepted findings remain visible in the HTML and text
reports and in the SBOM, with `euprovguard:sast:status=accepted` and their reason.
Acceptance records a review decision, not a fix: the SBOM analysis stays `in_triage`
and records `will_not_fix` with the reason. Open totals exclude accepted findings.

Use `-fail-on-findings` to exit with code 1 if any open CVE or SAST finding remains,
or if the scan is incomplete. Reports are written before the command exits.

## eIDAS QES & Legal Attribution

EUProvGuard provides the technical implementation for signing SBOMs with RSA-4096. However, under 
**eIDAS (EU) 2024/1183**, a signature is only "Qualified" (QES) if it is:
1.  Created by a **Qualified Signature Creation Device (QSCD)** (e.g., YubiKey 5, Nitrokey HSM).
2.  Based on a **Qualified Certificate** issued by a **Qualified Trust Service Provider (QTSP)**.

**Important:** EUProvGuard is *not* a QTSP. It acts as the signature creation application that 
integrates with your existing qualified infrastructure. The legal qualification of the signature 
depends entirely on the certificate and the hardware (QSCD) used, not on the software binary itself.

```bash
# Generate RSA-4096 key (development/testing only)
openssl genrsa -out private.pem 4096
openssl rsa -in private.pem -pubout -out public.pem
```

## Vulnerability Detection

EUProvGuard queries [OSV.dev](https://osv.dev) for accurate, real-time CVE matching across all scanned ecosystems. 
Vulnerabilities are cross-referenced with the [EUVD](https://euvd.enisa.europa.eu/) (ENISA EU Vulnerability Database) 
for CRA Art. 13 compliance.

Each finding names the release that fixes it, taken from the affected ranges of
the OSV record: the fix that closes the range containing the installed version.
Dependencies are queried in parallel; if OSV cannot be reached for one of them,
the findings of the others are kept and the scan is marked incomplete.

## The "Offline" Risk: Compliance Gaps

While EUProvGuard will function without an internet connection, **offline mode is typically insufficient for strict CRA/eIDAS alignment**:

1.  **CRA Article 13 & Annex I:** You are required to disclose "known vulnerabilities." If your tool is offline and misses a critical zero-day publically disclosed yesterday, your SBOM is technically non-compliant as it fails to "identify and remediate without delay."
2.  **eIDAS Article 26:** Qualified Timestamping (TSA) requires reaching a Trusted Service Provider (TSP) over RFC 3161. An offline signature lacks the "Qualified" status for legal non-repudiation in EU courts.
3.  **Hint Freshness:** The engine cannot fetch the OWASP CRS patterns, so no configuration and deployment hints are produced.

**Auditable Trail:** EUProvGuard creates an auditable chain of evidence (query timestamps and cryptographically hashed catalog provenance) required for regulatory review.

## FAQ

### Why does this look paranoid?

Because when it comes to legal compliance in the EU, paranoid is the correct baseline. CRA and eIDAS
carry real penalties. An SBOM that can't prove its own integrity in court is just a list.

### Why embed the CVE database anymore?

EUProvGuard removed the embedded CVE database because accuracy is paramount for CRA. Embedded snapshots 
become stale within weeks and fail the regulatory requirement for real-time risk management.

## Useful Links

- [Cyber Resilience Act](https://eur-lex.europa.eu/eli/reg/2024/2353/oj)
- [eIDAS Regulation](https://eur-lex.europa.eu/eli/reg/2024/1183/oj)
- [CycloneDX (v1.6)](https://cyclonedx.org/)

## License

MIT - see [LICENSE](LICENSE).

## AI Assistance Notice

Created with the help of AI (Perplexity) for legal compliance review and documentation drafting. 
All claims reviewed and validated by maintainer.

If you are a legal expert or security researcher, please feel free to contribute improvements or raise issues!
