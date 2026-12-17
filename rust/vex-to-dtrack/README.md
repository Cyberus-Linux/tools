# `vex-to-dtrack`

> [!WARNING]
> This tool is work in progress. It will change as the format of the VEX file that we publish
> evolves.

`vex-to-dtrack` brings the vulnerability assessments of the Cyberus Linux Security Tracker into
your [Dependency-Track](https://dependencytrack.org/) (DTrack) 5 project.

The Security Tracker publishes its assessments as a *VEX file*: statements such as "git is not
affected by CVE-2024-52005" or "busybox is affected by CVE-2025-46394, an update is pending".
`vex-to-dtrack` writes these statements into a DTrack project, so that its findings show what our
security engineers found out.

## Quick start

1. Get the VEX file of your Cyberus Linux release channel from the Security Tracker. If it is
   compressed, decompress it.
2. Create an API key in DTrack (see [API key](#api-key)) and set the environment:

   ```
   export DTRACK_URL=https://dtrack-api.example.com
   export DTRACK_TOKEN=odt_...
   ```

   `DTRACK_URL` is the URL of the DTrack **API server**, not of the frontend. To find it, open
   `https://<frontend>/static/config.json` and look at `API_BASE_URL`. If it is empty, the API
   server has the same URL as the frontend. Leave out the `/api` path: the tool adds it.
3. Look at what the tool would change. Without `--apply`, it changes nothing:

   ```
   nix run github:Cyberus-Linux/tools#vex-to-dtrack -- <PROJECT-UUID> vex.json
   ```
4. Apply the changes:

   ```
   nix run github:Cyberus-Linux/tools#vex-to-dtrack -- --apply <PROJECT-UUID> vex.json
   ```

Run the tool again whenever a new VEX file is published. A second run with the same VEX file
changes nothing.

## Requirements

- **Dependency-Track 5.** The tool uses its v2 API.
- **The same nixpkgs revision.** The tool matches packages by PURL and ignores versions. Build
  the SBOM of your project from the same nixpkgs revision as the VEX file. Otherwise, statements
  may be applied to package versions they weren't made for.
- **An API key** with the permissions below.

### API key

The tool reads the API key from the `DTRACK_TOKEN` environment variable. The team of the key
needs these permissions:

- `VIEW_PORTFOLIO`
- `VIEW_VULNERABILITY`
- `VULNERABILITY_ANALYSIS`
- `PORTFOLIO_MANAGEMENT` (or `PORTFOLIO_MANAGEMENT_UPDATE`)
- `POLICY_MANAGEMENT`

## Usage

```
vex-to-dtrack [OPTIONS] --dtrack-url <DTRACK_URL> <PROJECT> <VEX_FILE>
```

| Argument / option | Meaning |
|---|---|
| `<PROJECT>` | The UUID of the DTrack project. You find it in the URL of the project's page. |
| `<VEX_FILE>` | The VEX file. |
| `--dtrack-url <URL>` | The URL of the DTrack API server. Defaults to `$DTRACK_URL`. |
| `--apply` | Change the project. Without it, the tool only prints what it would change. |
| `-v`, `-vv` | Print more details, e.g. all affected findings instead of the first few. |

## What the tool changes

For every statement of the VEX file that concerns a component of your project, the tool:

- **Adds missing findings.** If a vulnerability affects a package (or is still being assessed)
  but DTrack didn't find it, the tool adds it as a finding.
- **Creates vulnerability policies.** Each assessment becomes a DTrack vulnerability policy.
  DTrack applies policies by itself whenever it analyzes the project, so they also cover new
  SBOM uploads and findings that appear later. Policies never suppress findings.

The tool manages only its own policies: their author is `vex-to-dtrack` and their name starts with
`vex-to-dtrack <PROJECT-UUID>`. It creates, updates and deletes them to match the VEX file, so
withdrawn assessments disappear from DTrack too. After applying, it starts an analysis of the
project, which applies the policies.

In DTrack, the history of each finding shows which policy changed it.

## Warnings

The tool warns about statements it can't apply, and why. It also lists findings
of DTrack that the VEX file doesn't mention. These keep whatever analysis they
have in DTrack.

## Why not DTrack's own VEX import?

DTrack can import VEX files itself, but the import:

- can't add vulnerabilities that DTrack's own analysis didn't find,
- applies the statements once, instead of to future findings too,
- can't withdraw a statement when an assessment changes,
- only matches the vulnerability identifier that DTrack happens to use. The tool's policies
  match all identifiers of a vulnerability, e.g. both its CVE and its GitHub advisory,
- silently ignores what it can't apply.

## Known limitations

- **Statements can apply to more package versions than intended.** If the VEX file only has a
  statement for one of several attributes with the same PURL (e.g. only for `go_1_25`, but not for
  `go_1_26`), the tool applies it to all of them.
- **Manual assessments are overwritten.** A policy of the tool wins over an analysis that someone
  set by hand in DTrack. Don't edit the tool's policies by hand either: the next run overwrites
  them.
