# `vex-to-dtrack`

Writes the statements of the VEX file published by the Cyberus Linux Security Tracker into a
[Dependency-Track](https://dependencytrack.org/) 5 project:

- Vulnerabilities that affect a package (`exploitable`, `in_triage` or no
  analysis) but that DTrack's analyzers didn't find are assigned to the
  matching components.
- Analyses become vulnerability policies, which DTrack applies itself whenever it
  analyzes the project. The tool manages its own policies (author
  `vex-to-dtrack`), and creates, updates and deletes them as needed.

VEX components are matched to project components by PURL, ignoring the version.
The project should therefore be built from the same nixpkgs revision as the VEX
file. Statements that disagree for the same PURL (e.g. `python312` and
`python313` both are `pkg:nix/python3`) are skipped.

Running the tool twice changes nothing the second time. Without `--apply`, it
only prints what it would change.

```
Write the statements of a VEX file into a Dependency-Track project

Usage: vex-to-dtrack [OPTIONS] --dtrack-url <DTRACK_URL> <PROJECT> <VEX_FILE>

Arguments:
  <PROJECT>   The UUID of the Dependency-Track project
  <VEX_FILE>  The VEX file, as published by the Cyberus Linux Security Tracker (uncompressed)

Options:
      --dtrack-url <DTRACK_URL>  The URL of the Dependency-Track API server (not the frontend) [env: DTRACK_URL=]
      --apply                    Change the project. Without this, only print what would change
  -v, --verbose...
  -h, --help                     Print help
  -V, --version                  Print version

The API key is read from the DTRACK_TOKEN environment variable. Its team needs these permissions: VIEW_PORTFOLIO, VIEW_VULNERABILITY, VULNERABILITY_ANALYSIS, PORTFOLIO_MANAGEMENT (or PORTFOLIO_MANAGEMENT_UPDATE) and POLICY_MANAGEMENT.
```

The API key is read from `DTRACK_TOKEN`. According to the API specifications,
it needs the permissions `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY`,
`VULNERABILITY_ANALYSIS`, `PORTFOLIO_MANAGEMENT` (or `PORTFOLIO_MANAGEMENT_UPDATE`)
and `POLICY_MANAGEMENT`.

To run it from this flake:

```
nix run .#vex-to-dtrack -- --help
```

## Why this tool exists

[Dependency-Track](https://dependencytrack.org/) (DTrack) is a web application that shows which
known vulnerabilities affect a software project. You upload a list of the project's components
(an SBOM), and DTrack looks up each component in public vulnerability databases. Every match
becomes a *finding*, which someone then has to assess: does this really affect us, and what are we
doing about it?

For Cyberus Linux, our security engineers already make this assessment in our Security Tracker,
for every package of a release channel. The tracker publishes their results as a *VEX file*: a list of statements such as "git is
not affected by CVE-2024-52005" or "busybox is affected by CVE-2025-46394, an update is pending".

DTrack can import VEX files itself. `vex-to-dtrack` exists because that import doesn't handle certain cases and also is pretty opaque when some things need action:

- **The import can't add vulnerabilities.** DTrack can only find vulnerabilities that come via the official feeds. Sometimes our security engineers find additional vulnerabilities.
- **The import can't add findings.** Even if DTrack knows about a vulnerability, it sometimes can't make the connection to a project (a finding). This tool adds findings to projects that our security engineers know affect the project. This can uncover hundreds of issues alone depending on how well DTrack understood the initial SBOM.
- **An import is a one-time update; the tool's statements keep working.** The tool turns each
  statement into a DTrack *vulnerability policy*: a rule that DTrack applies by itself whenever it
  analyzes the project, including after a new SBOM upload and for findings that appear later.
- **Statements can be withdrawn.** When our security engineers revise an assessment, the next run updates or deletes the policy, and DTrack updates the finding. An import can only add statements, never take them back.
- **It doesn't depend on which name DTrack uses for a vulnerability.** The same vulnerability often has several IDs (e.g. a CVE and a GitHub advisory). The policies match all of them.
- **Changes are visible and traceable.** Without `--apply`, the tool only prints what it would change. In DTrack, every finding's history shows which policy changed it. 
- **Changes that can't be applied leave actionable warnings.** Instead of being silently ignored, anything we cannot annotate will be visible in the tool's log.

## Open issues

Known problems from the code review that are not fixed yet.

### Statements are applied to attributes they don't cover

Several Nixpkgs attributes can have the same versionless PURL, e.g. `go_1_25`, `go_1_26` and
`go_1_27` are all `pkg:nix/go`. The tool groups statements by PURL and skips a group when its
attributes *disagree* (`Statement::conflicting`). It doesn't notice when only *some* of the
attributes have a statement at all: a CVE tracked only for `go_1_25` is applied to every Go
component in the project, including versions the tracker never said are affected.

### Manual assessments are overwritten.

 A policy wins over an analysis someone set by hand in DTrack.
