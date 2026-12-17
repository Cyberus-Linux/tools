//! Writes the statements of our VEX file into a Dependency-Track 5 project.
//!
//! - Vulnerabilities that DTrack's analyzers did not find become findings (v1 API).
//! - Analyses become vulnerability policies (v2 API), which DTrack applies itself.
//!
//! The policies of a project are synchronized: the tool creates, updates and deletes its
//! own policies, identified by their author and name prefix, so that running it twice
//! changes nothing the second time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Parser;
use futures::{StreamExt as _, TryStreamExt as _};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::level_filters::LevelFilter;
use uuid::Uuid;

use vex_to_dtrack::dtrack::{
    self, CreateVulnPolicyRequest, UpdateVulnPolicyRequest, VulnerabilityId,
};

/// The author of all policies this tool manages.
const POLICY_AUTHOR: &str = "vex-to-dtrack";

/// The description of all policies this tool manages.
const POLICY_DESCRIPTION: &str =
    "Managed by vex-to-dtrack from the Cyberus Linux VEX file. Manual changes are overwritten.";

/// The VEX property with the identifier of the finding an alias belongs to.
const CANONICAL_ADVISORY_PROPERTY: &str = "cyberus-linux:canonical-advisory";

/// What the API key needs, according to the API specifications of DTrack 5.2.1.
const TOKEN_HELP: &str = "The API key is read from the DTRACK_TOKEN environment variable. \
Its team needs these permissions: VIEW_PORTFOLIO, VIEW_VULNERABILITY, VULNERABILITY_ANALYSIS, \
PORTFOLIO_MANAGEMENT (or PORTFOLIO_MANAGEMENT_UPDATE) and POLICY_MANAGEMENT.";

/// Write the statements of a VEX file into a Dependency-Track project.
///
/// The project should be built from the same nixpkgs revision as the VEX file.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None, after_help = TOKEN_HELP)]
struct Args {
    /// The URL of the Dependency-Track API server (not the frontend).
    #[arg(long, env = "DTRACK_URL")]
    dtrack_url: String,

    /// Change the project. Without this, only print what would change.
    #[arg(long)]
    apply: bool,

    /// The UUID of the Dependency-Track project.
    project: Uuid,

    /// The VEX file, as published by the Cyberus Linux Security Tracker (uncompressed).
    vex_file: PathBuf,

    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

/// The parts of the CycloneDX VEX file that this tool needs.
#[derive(Deserialize, Debug)]
struct Vex {
    #[serde(default)]
    components: Vec<VexComponent>,
    #[serde(default)]
    vulnerabilities: Vec<VexVulnerability>,
}

#[derive(Deserialize, Debug)]
struct VexComponent {
    #[serde(rename = "bom-ref")]
    bom_ref: Option<String>,
    purl: Option<String>,
}

#[derive(Deserialize, Debug)]
struct VexVulnerability {
    id: String,
    #[serde(default)]
    affects: Vec<VexAffects>,
    analysis: Option<VexAnalysis>,
    #[serde(default)]
    properties: Vec<VexProperty>,
}

#[derive(Deserialize, Debug)]
struct VexAffects {
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
struct VexAnalysis {
    state: Option<String>,
    justification: Option<String>,
    #[serde(default)]
    response: Vec<String>,
    detail: Option<String>,
}

#[derive(Deserialize, Debug)]
struct VexProperty {
    name: String,
    value: Option<String>,
}

impl VexVulnerability {
    fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.value.as_deref())
    }
}

/// One vulnerability of one package, with all its aliases.
#[derive(Debug)]
struct Statement {
    /// The PURL without version and qualifiers, e.g. `pkg:nix/git`.
    purl: String,
    /// The identifier of the finding in the tracker.
    canonical: String,
    /// All identifiers of the vulnerability, sorted.
    aliases: BTreeSet<String>,
    analysis: Option<VexAnalysis>,
    /// Whether the VEX file says different things about the package. This happens when
    /// several Nixpkgs attributes have the same versionless PURL, e.g. `python312` and
    /// `python313`. Without versions, we can't tell which statement applies.
    conflicting: bool,
}

impl Statement {
    /// The alias to assign, if the vulnerability is no finding yet: the CVE, otherwise the
    /// GHSA. Dependency-Track doesn't know other identifiers.
    fn preferred_vulnerability(&self) -> Option<VulnerabilityId> {
        let find = |prefix: &str, source: &str| {
            self.aliases
                .iter()
                .find(|a| a.starts_with(prefix))
                .map(|a| VulnerabilityId {
                    source: source.to_owned(),
                    vuln_id: a.clone(),
                })
        };
        find("CVE-", "NVD").or_else(|| find("GHSA-", "GITHUB"))
    }

    fn state(&self) -> Option<&str> {
        self.analysis.as_ref().and_then(|a| a.state.as_deref())
    }

    /// Whether the vulnerability affects the package, so it should be a finding.
    fn is_affecting(&self) -> bool {
        matches!(self.state(), None | Some("exploitable" | "in_triage"))
    }
}

/// A finding to create.
struct Assignment<'a> {
    vulnerability: VulnerabilityId,
    component: &'a dtrack::Component,
}

/// Why the tool can't apply a statement of the VEX file to the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    Conflicting,
    NoCveOrGhsa,
    UnknownToDtrack,
}

impl Reason {
    fn explanation(self) -> &'static str {
        match self {
            Reason::Conflicting => {
                "the VEX file has different statements for different versions of the \
                 package, but doesn't say which version each statement is for (its PURLs \
                 have no versions). This is a known limitation of the VEX file and will be \
                 fixed. Until then, the tool sets neither a finding nor an analysis for them."
            }
            Reason::NoCveOrGhsa => {
                "the vulnerability has neither a CVE nor a GHSA identifier, so the tool \
                 can't make it a finding in Dependency-Track."
            }
            Reason::UnknownToDtrack => {
                "Dependency-Track doesn't know the vulnerability yet, so the tool can't make \
                 it a finding. Enable its vulnerability source in Dependency-Track (GitHub \
                 Advisories for GHSA-…) or wait for its next mirror run, then run this tool \
                 again."
            }
        }
    }
}

/// A statement that the tool can't apply, and the components it concerns.
struct Skipped<'a> {
    statement: &'a Statement,
    components: Vec<&'a dtrack::Component>,
}

fn component_name(component: &dtrack::Component) -> &str {
    component.purl.as_deref().unwrap_or(&component.name)
}

/// Print a warning and an indented table below it. Each row is a list of columns.
fn report_table(header: &str, rows: &[Vec<String>]) {
    tracing::warn!("{header}");
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths = (0..columns)
        .map(|i| {
            rows.iter()
                .filter(|row| i + 1 < row.len())
                .map(|row| row[i].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect::<Vec<_>>();
    for row in rows {
        let line = row
            .iter()
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        eprintln!("  {}", line.trim_end());
    }
}

/// Print the statements the tool can't apply, one per line, with their state, the
/// components they concern and their other identifiers.
fn report_skipped(skipped: &BTreeMap<Reason, Vec<Skipped>>) {
    for (reason, skipped) in skipped {
        let rows = skipped
            .iter()
            .map(
                |Skipped {
                     statement,
                     components,
                 }| {
                    let others = statement
                        .aliases
                        .iter()
                        .filter(|a| **a != statement.canonical)
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    let state = if statement.conflicting {
                        "various"
                    } else {
                        statement.state().unwrap_or("-")
                    };
                    let components = components
                        .iter()
                        .map(|c| component_name(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let mut row = vec![statement.canonical.clone(), state.to_owned(), components];
                    if !others.is_empty() {
                        row.push(format!("(also {})", others.join(", ")));
                    }
                    row
                },
            )
            .collect::<Vec<_>>();
        report_table(
            &format!(
                "Not applying {} statements: {} These are:",
                skipped.len(),
                reason.explanation()
            ),
            &rows,
        );
    }
}

/// Print the findings of Dependency-Track that the VEX file says nothing about, one line
/// per component. These keep whatever analysis Dependency-Track has.
fn report_unstated(header: &str, findings: &BTreeMap<&str, Vec<&str>>, verbose: bool) {
    if findings.is_empty() {
        return;
    }
    const SHOWN: usize = 6;
    let rows = findings
        .iter()
        .map(|(component, ids)| {
            let shown = if verbose { ids.len() } else { SHOWN };
            let mut list = ids
                .iter()
                .take(shown)
                .copied()
                .collect::<Vec<_>>()
                .join(", ");
            if ids.len() > SHOWN && !verbose {
                list.push_str(&format!(" and {} more (-v lists all)", ids.len() - SHOWN));
            }
            vec![component.to_string(), list]
        })
        .collect::<Vec<_>>();
    let total: usize = findings.values().map(Vec::len).sum();
    report_table(
        &format!("{total} findings of Dependency-Track {header}:"),
        &rows,
    );
}

/// Strip the version, qualifiers and subpath from a PURL.
fn purl_base(purl: &str) -> &str {
    let purl = purl.split(['?', '#']).next().unwrap_or(purl);
    purl.split('@').next().unwrap_or(purl)
}

/// Group the VEX entries into one statement per package and finding.
fn statements(vex: &Vex) -> Vec<Statement> {
    let purls: HashMap<&str, &str> = vex
        .components
        .iter()
        .filter_map(|c| Some((c.bom_ref.as_deref()?, purl_base(c.purl.as_deref()?))))
        .collect();

    let mut statements: BTreeMap<(String, String), Statement> = BTreeMap::new();

    for vulnerability in &vex.vulnerabilities {
        let canonical = vulnerability
            .property(CANONICAL_ADVISORY_PROPERTY)
            .unwrap_or(&vulnerability.id);

        for affects in &vulnerability.affects {
            let Some(purl) = purls.get(affects.reference.as_str()) else {
                tracing::debug!("{} has no PURL. Skipping.", affects.reference);
                continue;
            };

            let statement = statements
                .entry((purl.to_string(), canonical.to_owned()))
                .or_insert_with(|| Statement {
                    purl: purl.to_string(),
                    canonical: canonical.to_owned(),
                    aliases: BTreeSet::new(),
                    analysis: vulnerability.analysis.clone(),
                    conflicting: false,
                });
            statement.aliases.insert(vulnerability.id.clone());
            statement.conflicting |= statement.analysis != vulnerability.analysis;
        }
    }

    statements.into_values().collect()
}

/// Escape a string for a CEL string literal.
fn cel_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The policy for a statement, if it makes one.
fn policy_for(project: &Uuid, statement: &Statement) -> Result<Option<CreateVulnPolicyRequest>> {
    let Some(analysis) = &statement.analysis else {
        return Ok(None);
    };
    let Some(state) = &analysis.state else {
        return Ok(None);
    };

    let state = match state.as_str() {
        // DTrack doesn't know `resolved_with_pedigree`.
        "resolved_with_pedigree" => "resolved",
        state => state,
    };

    // The VEX values are the lowercase versions of DTrack's. Deserializing the policy
    // below checks them.
    let mut dtrack_analysis = json!({
        "state": state.to_uppercase(),
        // Don't hide findings. Customers should see what we say about them.
        "suppress": false,
    });
    if let Some(justification) = &analysis.justification {
        dtrack_analysis["justification"] = justification.to_uppercase().into();
    }
    if let Some(response) = analysis.response.first() {
        dtrack_analysis["vendor_response"] = response.to_uppercase().into();
    }
    if let Some(detail) = &analysis.detail {
        dtrack_analysis["details"] = detail.clone().into();
    }

    let aliases = statement
        .aliases
        .iter()
        .map(|a| cel_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    let purl = &statement.purl;
    let condition = format!(
        "project.uuid == {project} && vuln.id in [{aliases}] && (component.purl == {purl} || component.purl.startsWith({purl_at}) || component.purl.startsWith({purl_q}))",
        project = cel_string(&project.to_string()),
        purl = cel_string(purl),
        purl_at = cel_string(&format!("{purl}@")),
        purl_q = cel_string(&format!("{purl}?")),
    );

    let policy = json!({
        "name": policy_name(project, statement),
        "author": POLICY_AUTHOR,
        "description": POLICY_DESCRIPTION,
        "condition": condition,
        "analysis": dtrack_analysis,
        "operation_mode": "APPLY",
    });

    serde_json::from_value(policy.clone())
        .map(Some)
        .with_context(|| format!("Invalid policy: {policy}"))
}

/// The prefix of the names of all policies of a project.
///
/// This prefix is how the tool recognizes its own policies. If it changes, the
/// tool no longer finds the policies of earlier runs.
fn policy_name_prefix(project: &Uuid) -> String {
    format!("{POLICY_AUTHOR} {project} ")
}

/// The name of the policy for a statement.
///
/// The name identifies the policy across runs: the synchronization matches existing
/// policies to statements by name only. It must therefore stay stable and must only
/// contain what identifies the statement, never what it says (e.g. the analysis
/// state).
fn policy_name(project: &Uuid, statement: &Statement) -> String {
    format!(
        "{}{} {}",
        policy_name_prefix(project),
        statement.purl,
        statement.canonical
    )
}

/// The fields of a policy that this tool sets, for comparison.
fn policy_fields(policy: &impl serde::Serialize) -> Result<Value> {
    let value = serde_json::to_value(policy)?;
    Ok(json!({
        "author": value["author"],
        "description": value["description"],
        "condition": value["condition"],
        "analysis": value["analysis"],
        "operation_mode": value["operation_mode"],
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let level = match args.verbose {
        0 => LevelFilter::INFO,
        1 => LevelFilter::DEBUG,
        _ => LevelFilter::TRACE,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .init();

    let api_key = std::env::var("DTRACK_TOKEN").unwrap_or_default();
    if api_key.trim().is_empty() {
        bail!("DTRACK_TOKEN is not set or empty. {TOKEN_HELP}");
    }
    let client = dtrack::Client::new(&args.dtrack_url, &api_key)?;
    let project = &args.project;

    let vex: Vex = serde_json::from_slice(
        &std::fs::read(&args.vex_file)
            .with_context(|| format!("Failed to read {}", args.vex_file.display()))?,
    )
    .with_context(|| format!("Failed to parse {}", args.vex_file.display()))?;
    let statements = statements(&vex);

    // The components of the project by versionless PURL.
    let project_components = client.project_components(project).await?;
    let mut components: BTreeMap<&str, Vec<&dtrack::Component>> = BTreeMap::new();
    for component in &project_components {
        if let Some(purl) = &component.purl {
            components
                .entry(purl_base(purl))
                .or_default()
                .push(component);
        }
    }

    let findings = client.project_findings(project).await?;

    let mut desired_policies: BTreeMap<String, CreateVulnPolicyRequest> = BTreeMap::new();
    let mut skipped: BTreeMap<Reason, Vec<Skipped>> = BTreeMap::new();
    // Affecting statements and the components that lack them as findings.
    let mut missing_findings = vec![];

    for statement in &statements {
        let Some(matching) = components.get(statement.purl.as_str()) else {
            continue;
        };

        if statement.conflicting {
            skipped
                .entry(Reason::Conflicting)
                .or_default()
                .push(Skipped {
                    statement,
                    components: matching.clone(),
                });
            continue;
        }

        if statement.is_affecting() {
            // DTrack may know the finding under any of the aliases.
            let missing = matching
                .iter()
                .filter(|component| {
                    !findings.iter().any(|(uuid, id)| {
                        *uuid == component.uuid && statement.aliases.contains(&id.vuln_id)
                    })
                })
                .copied()
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                match statement.preferred_vulnerability() {
                    None => skipped
                        .entry(Reason::NoCveOrGhsa)
                        .or_default()
                        .push(Skipped {
                            statement,
                            components: missing,
                        }),
                    Some(vulnerability) => {
                        missing_findings.push((statement, vulnerability, missing));
                    }
                }
            }
        }

        if let Some(policy) = policy_for(project, statement)? {
            desired_policies.insert(policy.name.to_string(), policy);
        }
    }

    // DTrack can only create findings for vulnerabilities it knows.
    let known: HashMap<&VulnerabilityId, bool> = futures::stream::iter(
        missing_findings
            .iter()
            .map(|(_, vulnerability, _)| vulnerability)
            .collect::<BTreeSet<_>>(),
    )
    .map(|vulnerability| (vulnerability, &client))
    .map(|(vulnerability, client)| async move {
        Ok::<_, anyhow::Error>((
            vulnerability,
            client.vulnerability_exists(vulnerability).await?,
        ))
    })
    .buffer_unordered(10)
    .try_collect()
    .await?;

    let mut assignments: Vec<Assignment> = vec![];
    for (statement, vulnerability, missing) in &missing_findings {
        if known[vulnerability] {
            assignments.extend(missing.iter().map(|component| Assignment {
                vulnerability: vulnerability.clone(),
                component,
            }));
        } else {
            skipped
                .entry(Reason::UnknownToDtrack)
                .or_default()
                .push(Skipped {
                    statement,
                    components: missing.clone(),
                });
        }
    }

    // The findings of DTrack that the VEX file says nothing about, by component.
    let mut vex_aliases: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for statement in &statements {
        vex_aliases
            .entry(&statement.purl)
            .or_default()
            .extend(statement.aliases.iter().map(String::as_str));
    }
    let components_by_uuid: HashMap<Uuid, &dtrack::Component> =
        project_components.iter().map(|c| (c.uuid, c)).collect();
    let mut package_not_in_vex: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut vulnerability_not_in_vex: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (uuid, id) in &findings {
        let Some(component) = components_by_uuid.get(uuid) else {
            continue;
        };
        let name = component_name(component);
        let unstated = match vex_aliases.get(purl_base(name)) {
            None => &mut package_not_in_vex,
            Some(aliases) if !aliases.contains(id.vuln_id.as_str()) => {
                &mut vulnerability_not_in_vex
            }
            Some(_) => continue,
        };
        unstated.entry(name).or_default().push(&id.vuln_id);
    }

    tracing::info!(
        "Read {} statements, of which {} concern the {} components of the project.",
        statements.len(),
        statements
            .iter()
            .filter(|s| components.contains_key(s.purl.as_str()))
            .count(),
        project_components.len(),
    );
    report_skipped(&skipped);
    report_unstated(
        "concern packages that the VEX file doesn't mention, e.g. because the tracker \
         doesn't support them in this channel. They keep Dependency-Track's analysis",
        &package_not_in_vex,
        args.verbose > 0,
    );
    report_unstated(
        "concern vulnerabilities that the VEX file doesn't mention for the package, \
         e.g. because the tracker hasn't assessed them or knows them under another \
         identifier. They keep Dependency-Track's analysis",
        &vulnerability_not_in_vex,
        args.verbose > 0,
    );

    // Compare with the policies we created before.
    let prefix = policy_name_prefix(project);
    let our_policies = client
        .vuln_policies()
        .await?
        .into_iter()
        .filter(|p| p.author.as_deref() == Some(POLICY_AUTHOR) && p.name.starts_with(&prefix))
        .map(|p| p.uuid)
        .collect::<Vec<_>>();
    let our_policies = client.vuln_policies_by_uuid(our_policies).await?;

    // Removing the matched policies from `desired_policies` leaves those to create, and
    // makes duplicates of existing policies end up as deletes.
    let mut updates: Vec<(Uuid, UpdateVulnPolicyRequest)> = vec![];
    let mut deletes: Vec<(Uuid, String)> = vec![];
    for existing in &our_policies {
        let name = existing.name.to_string();
        match desired_policies.remove(&name) {
            Some(desired) if policy_fields(existing)? != policy_fields(&desired)? => {
                updates.push((
                    existing.uuid,
                    serde_json::from_value(serde_json::to_value(desired)?)?,
                ));
            }
            Some(_) => {}
            None => deletes.push((existing.uuid, name)),
        }
    }
    let creates = desired_policies.into_values().collect::<Vec<_>>();

    for Assignment {
        vulnerability,
        component,
    } in &assignments
    {
        println!(
            "assign {}/{} to {} ({})",
            vulnerability.source,
            vulnerability.vuln_id,
            component_name(component),
            component.uuid
        );
    }
    for policy in &creates {
        println!("create policy {}", *policy.name);
    }
    for (_, policy) in &updates {
        println!("update policy {}", *policy.name);
    }
    for (_, name) in &deletes {
        println!("delete policy {name}");
    }
    tracing::info!(
        "{} findings to create; policies: {} to create, {} to update, {} to delete, {} unchanged.",
        assignments.len(),
        creates.len(),
        updates.len(),
        deletes.len(),
        our_policies.len() - updates.len() - deletes.len(),
    );

    if !args.apply {
        tracing::info!("This was a dry run. Pass --apply to change the project.");
        return Ok(());
    }

    for Assignment {
        vulnerability,
        component,
    } in &assignments
    {
        client
            .assign_vulnerability(vulnerability, &component.uuid)
            .await?;
    }

    for policy in &creates {
        client.create_vuln_policy(policy).await?;
    }
    for (uuid, policy) in &updates {
        client.update_vuln_policy(uuid, policy).await?;
    }
    for (uuid, _) in &deletes {
        client.delete_vuln_policy(uuid).await?;
    }

    // Policies only take effect when the project is analyzed.
    client.analyze_project(project).await?;
    tracing::info!("Done. The project is being analyzed, which applies the policies.");

    Ok(())
}
