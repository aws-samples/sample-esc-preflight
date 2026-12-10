//! Command-line entry point and exit-code contract.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};

use crate::depth::DepthSource;
use crate::error::{Result, ScanError};
use crate::model::{SourceFormat, Template};
use crate::provider::{self, aws_call, china, http, knowledge, live, partition, schema, terraform};
use crate::report::{self, KnowledgeProvenance, Provenance, Report, TerraformProvenance};
use crate::type_mapper::{Check, Mapping, TypeMapper};
use crate::{depth, deviation, extractor, matcher, reader};
use crate::{output, remediation, tui};

/// The target Region of every command without `--to`.
pub const DEFAULT_REGION: &str = "eusc-de-east-1";

#[derive(Debug, Parser)]
#[command(
    name = "esc-preflight",
    version,
    about = "Preflight check for the AWS European Sovereign Cloud: reports what in a CloudFormation template, CDK app or Terraform plan breaks there, and why."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Scan a CloudFormation template, a CDK cloud assembly or a Terraform plan.
    #[command(after_help = SCAN_HELP)]
    Scan(ScanArgs),
    /// Plan the move: how each resource reaches the target, in waves.
    #[command(after_help = PLAN_HELP)]
    Plan(PlanArgs),
    /// Compare two Regions: what --from offers that --to does not.
    #[command(after_help = COMPARE_HELP)]
    Compare(CompareArgs),
    /// Write a new version of a CloudFormation or AWS SAM template with the fixes applied.
    #[command(after_help = REWRITE_HELP)]
    Rewrite(RewriteArgs),
}

#[derive(Debug, clap::Args)]
struct RewriteArgs {
    /// The CloudFormation or AWS SAM template to read (JSON or YAML). It is never
    /// modified.
    path: String,
    /// The new version to write, replacing a file only with --force. Must not be the input
    /// or the report, also through a link. Missing directories are created.
    #[arg(long)]
    out: PathBuf,
    /// Replace --out when it exists.
    #[arg(long)]
    force: bool,
    /// Also check the target account (read-only), with the default credential chain.
    #[arg(long)]
    live: bool,
    /// AWS profile for live mode. Implies --live.
    #[arg(long)]
    profile: Option<String>,
    /// Role to assume for live mode, on top of the profile or default credentials.
    /// Implies --live.
    #[arg(long)]
    role_arn: Option<String>,
    /// Write the JSON report here. Without it, the report goes to stdout when stdout is
    /// redirected or piped. Must not be the input or --out.
    #[arg(long)]
    report: Option<PathBuf>,
    /// Indent the JSON report for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// Exit 2 when the new version still has a finding of this kind.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// The Region to move to.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// The Region the workload runs in today. For a template that does not say which
    /// Region it was written for, a literal of this Region means the deployment's own
    /// Region, and the rewrite replaces it.
    #[arg(long)]
    from: Option<String>,
    /// Account the input moves to, for a move to another account. Literals of other
    /// accounts then break.
    #[arg(long, value_parser = account_id)]
    account: Option<String>,
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 60)]
    timeout: u64,
    /// Do not print the summary to stderr.
    #[arg(long, short)]
    quiet: bool,
}

const REWRITE_HELP: &str = "\
Scans the template, applies the `fix` changes of the report to a copy, writes it to --out
and scans the copy again. The input is never modified, and comments and layout outside
the edited values stay. Changes that need a decision (`propose`, `flag`) are left for the
esc-preflight agent skill. For a CDK app, a cdk.out directory or Terraform, use the skill.
The template is read on its own, also when it sits in a cdk.out directory.

The summary goes to stderr. The JSON report goes to --report, or to stdout when that is
redirected. It lists the edits made and the edits skipped, each with its path, the text
found and the replacement or the reason, and what the new version still needs.

Examples:
  esc-preflight rewrite template.yaml --from eu-central-1 --out template.esc.yaml
  esc-preflight rewrite template.json --out out/template.json --report rewrite.json --fail-on blocker

Exit codes:
  0  new version written
  1  invalid input or arguments
  2  a --fail-on finding exists in the new version
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, clap::Args)]
struct PlanArgs {
    #[command(flatten)]
    scan: ScanArgs,
}

const PLAN_HELP: &str = "\
The plan runs the scan, then reads the bundled mechanism rules for a move with IaC:
which resources redeploy, which data stores to fill before or after deploying, which
a scan finding blocks, and which need a decision. The plan executes nothing. --out
takes the plan JSON; the scan options apply to the scan it runs.

Examples:
  esc-preflight plan --from eu-central-1
  esc-preflight plan template.yaml --from eu-central-1 --to eusc-de-east-1 --out plan.json

Exit codes:
  0  plan produced
  1  invalid input or arguments
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, clap::Args)]
struct CompareArgs {
    /// The Region the workload runs in today.
    #[arg(long)]
    from: String,
    /// The Region to compare it with.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// Read the --to Region's registry from the account, with the default credential
    /// chain.
    #[arg(long)]
    live: bool,
    /// AWS profile for the --to Region: its registry and resource schemas replace the
    /// public data. Implies --live.
    #[arg(long)]
    profile: Option<String>,
    /// Role to assume in the --to Region, on top of the profile or default credentials.
    #[arg(long)]
    role_arn: Option<String>,
    /// Also read the --to Region's resource schemas from the account to compare
    /// properties. Needs --profile or --role-arn; takes several minutes.
    #[arg(long)]
    properties: bool,
    /// Write the JSON report here. Without it, the report goes to stdout when stdout is
    /// redirected or piped.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 60)]
    timeout: u64,
    /// Indent the JSON report for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// Do not print the summary to stderr.
    #[arg(long, short)]
    quiet: bool,
}

const COMPARE_HELP: &str = "\
Public mode reads both Regions from the Builder Center capabilities API and the AWS
Knowledge MCP server and, where both publish one, their CloudFormation schema bundles.
With --live, --profile or --role-arn, the --to Region's CloudFormation registry is read
from the account; --properties also reads its resource schemas, which takes several
minutes.

Examples:
  esc-preflight compare --from eu-central-1
  esc-preflight compare --from eu-central-1 --to eusc-de-east-1 --profile esc --properties --out c.json

Exit codes:
  0  report produced
  1  invalid input or arguments
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// CloudFormation template (JSON or YAML), CDK app or `cdk.out` directory, or
    /// `terraform show -json` output. Default: the current directory, or piped stdin.
    path: Option<String>,
    /// Also check the target account (read-only), with the default credential chain.
    #[arg(long)]
    live: bool,
    /// AWS profile for live mode. Implies --live.
    #[arg(long)]
    profile: Option<String>,
    /// Role to assume for live mode, on top of the profile or default credentials.
    /// Implies --live.
    #[arg(long)]
    role_arn: Option<String>,
    /// Write the JSON report here. Without it, the report goes to stdout when stdout is
    /// redirected or piped.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Report every resource, not only those that need action or verification, and
    /// every difference the partition's user guide documents for the services in the input.
    #[arg(long)]
    all: bool,
    /// Indent the JSON report for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// Exit 2 when a finding of this kind exists.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
    /// The Region to move to.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// The Region the workload runs in today. For a template that does not say which
    /// Region it was written for, a literal of this Region means the deployment's own
    /// Region; `plan` also applies the partition limits of the move. In `plan`, it is
    /// the source even when a CDK assembly or Terraform plan names another Region,
    /// whose literals keep the Region it names.
    #[arg(long)]
    from: Option<String>,
    /// Account the input moves to, for a move to another account. Literals of other
    /// accounts then break.
    #[arg(long, value_parser = account_id)]
    account: Option<String>,
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 60)]
    timeout: u64,
    /// Do not print the summary to stderr.
    #[arg(long, short)]
    quiet: bool,
}

const SCAN_HELP: &str = "\
The summary goes to stderr; the JSON report to --out, or to stdout when it is redirected.

Examples:
  esc-preflight scan
  esc-preflight scan --profile esc
  esc-preflight scan template.yaml --out report.json
  terraform show -json tfplan | esc-preflight scan --fail-on blocker

Exit codes:
  0  report produced
  1  invalid input or arguments
  2  a --fail-on finding exists
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// Not available, a value or property the region does not offer, a documented
    /// deviation, or a failed account check.
    Blocker,
    /// Any hardcoded value, environment literal or documented dependency.
    Hazard,
    /// Any disputed or cannot-assess finding, or a guide conflict.
    Disputed,
}

pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    let result = match &cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Plan(args) => run_plan(args),
        Command::Compare(args) => run_compare(args),
        Command::Rewrite(args) => run_rewrite(args),
    };
    result.unwrap_or_else(|e| {
        eprintln!("error: {}", printable(&e.to_string()));
        e.exit_code()
    })
}

/// An error message for the terminal. Messages quote the input and remote replies, so
/// control characters are replaced like everywhere else on stderr; line breaks stay.
fn printable(message: &str) -> String {
    message
        .split('\n')
        .map(crate::report::clean)
        .collect::<Vec<_>>()
        .join("\n")
}

/// `--from` and `--to` name known Regions, and not the same one.
fn check_regions(from: Option<&str>, to: &str) -> Result<()> {
    if let Some(f) = from {
        partition::facts(f)?;
        if f == to {
            return Err(ScanError::Input(
                "--from and --to name the same Region".into(),
            ));
        }
    }
    Ok(())
}

fn run_scan(args: &ScanArgs) -> Result<i32> {
    check_regions(args.from.as_deref(), &args.to)?;
    let started = Instant::now();
    tui::start(&format!("Scanning for {}", args.to), !args.quiet);
    let assessed = assess(args);
    tui::stop();
    let (mut report, ..) = assessed?;
    // The summary, which the exit code and stderr read, covers every finding.
    if !args.all {
        report::gaps_only(&mut report);
    }
    let json = write_json(
        args.out.as_deref(),
        &output::to_json(&output::scan(&report), args.pretty),
    )?;
    if !args.quiet {
        let run = tui::Run {
            elapsed: Some(started.elapsed()),
            json,
        };
        eprint!(
            "{}",
            report::text_summary(&report, tui::Style::for_stderr(), &run)
        );
    }
    Ok(match args.fail_on {
        Some(f) if fails(report.outcome, f) => 2,
        _ => 0,
    })
}

/// The JSON to `out`, or to stdout when it is redirected or piped; where it went.
fn write_json(out: Option<&std::path::Path>, json: &str) -> Result<tui::Destination> {
    Ok(match out {
        Some(p) => {
            replace_file(p, json)
                .map_err(|e| ScanError::Input(format!("cannot write {}: {e}", p.display())))?;
            tui::Destination::File(p.display().to_string())
        }
        None if !std::io::stdout().is_terminal() => {
            print!("{json}");
            tui::Destination::Stdout
        }
        None => tui::Destination::Nowhere,
    })
}

/// Writes `p` through a new file in the same directory, renamed over it. The rename
/// replaces a symlink at `p` instead of writing through it, so a planted link cannot
/// point the report at another file, and readers never see a partial report. An
/// existing file keeps its permissions.
fn replace_file(p: &std::path::Path, contents: &str) -> std::io::Result<()> {
    // This process's own stdout or stderr (`--out /dev/stdout > file`) is written
    // through its handle: reopening the path would truncate a file opened with `>>`.
    // So `--out f >> f` appends, as the redirection asks.
    // A terminal, pipe or `/dev/null` is written to as before. A rename would replace
    // the link or device with a regular file.
    if let Ok(m) = std::fs::metadata(p) {
        if let Some(s) = std_stream(&m) {
            return s.write(contents);
        }
        if is_stream(&m) {
            return std::fs::write(p, contents);
        }
    }
    // An existing regular file that is not a link may still be rewritten in place when
    // its directory takes no new file (read-only directory, bind mount).
    let plain = std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    replace_via_rename(p, contents).or_else(|e| {
        if plain {
            std::fs::write(p, contents)
        } else {
            Err(e)
        }
    })
}

#[cfg(unix)]
fn is_stream(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_char_device() || m.file_type().is_fifo()
}

#[cfg(not(unix))]
fn is_stream(_: &std::fs::Metadata) -> bool {
    false
}

#[derive(Debug, PartialEq, Eq)]
enum StdStream {
    Out,
    Err,
}

impl StdStream {
    fn write(&self, contents: &str) -> std::io::Result<()> {
        use std::io::Write;
        match self {
            Self::Out => {
                let mut o = std::io::stdout().lock();
                o.write_all(contents.as_bytes())?;
                o.flush()
            }
            Self::Err => std::io::stderr().lock().write_all(contents.as_bytes()),
        }
    }
}

/// The standard stream that is the file `m` describes, if any.
#[cfg(unix)]
fn std_stream(m: &std::fs::Metadata) -> Option<StdStream> {
    use std::os::fd::{AsFd, BorrowedFd};
    let is = |fd: BorrowedFd<'_>| {
        fd.try_clone_to_owned()
            .and_then(|fd| std::fs::File::from(fd).metadata())
            .is_ok_and(|s| same_file(&s, m))
    };
    if is(std::io::stdout().as_fd()) {
        Some(StdStream::Out)
    } else if is(std::io::stderr().as_fd()) {
        Some(StdStream::Err)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn std_stream(_: &std::fs::Metadata) -> Option<StdStream> {
    None
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    false
}

/// `a` and `b` name one file: the same path after links are resolved, or two names
/// (hard links) of one file.
fn same_target(a: &std::path::Path, b: &std::path::Path) -> bool {
    let resolved = |p: &std::path::Path| resolve(p);
    if resolved(a).is_some_and(|x| Some(x) == resolved(b)) {
        return true;
    }
    std::fs::metadata(a)
        .ok()
        .zip(std::fs::metadata(b).ok())
        .is_some_and(|(x, y)| same_file(&x, &y))
}

/// The file `p` names once it exists: its longest existing ancestor with links resolved,
/// then the missing rest without `.` and `..`. None of the rest exists, so none of it can
/// be a link.
fn resolve(p: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::Component;
    let abs = std::path::absolute(p).ok()?;
    let mut base = abs.as_path();
    let mut rest = Vec::new();
    let real = loop {
        if let Ok(real) = base.canonicalize() {
            break real;
        }
        rest.push(base.components().next_back()?);
        base = base.parent()?;
    };
    let mut out = real;
    for c in rest.into_iter().rev() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    Some(out)
}

fn replace_via_rename(p: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => std::path::Path::new("."),
    };
    let name = p
        .file_name()
        .ok_or_else(|| std::io::Error::other("not a file name"))?;
    let existing = std::fs::symlink_metadata(p)
        .ok()
        .filter(std::fs::Metadata::is_file);
    let mut attempt = 0u32;
    let (tmp, mut file) = loop {
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".{}.{attempt}.tmp", std::process::id()));
        let tmp = dir.join(tmp_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| match &existing {
            Some(m) => std::fs::set_permissions(&tmp, m.permissions()),
            None => Ok(()),
        })
        .and_then(|()| std::fs::rename(&tmp, p));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// What the sources gave for one input: everything `evaluate` reads besides the input.
struct Fetched {
    data: provider::PublicData,
    /// The depth checks of the input, with the answers the sources gave.
    depth: BTreeMap<String, Vec<depth::DepthCheck>>,
    offered: depth::Offered,
    /// The resource types whose schemas the property checks read.
    schema_types: BTreeSet<String>,
    live: Option<crate::matcher::Live>,
    live_prov: Option<live::LiveProvenance>,
    account: Option<crate::account::AccountChecks>,
    schemas: Option<(schema::SchemaProvenance, schema::Schemas)>,
    schema_denied: bool,
    fetched_at: String,
}

/// Reads the public sources, and the account in live mode, for `template`. Tests
/// replace it to run offline and to count how often a command fetches.
type Fetch<'a> = &'a dyn Fn(&ScanArgs, &Template) -> Result<Fetched>;

/// The scan: the full report, the input and the target's partition facts.
fn assess(args: &ScanArgs) -> Result<(Report, Template, extractor::PartitionFacts)> {
    assess_with(args, &fetch)
}

fn assess_with(
    args: &ScanArgs,
    fetch: Fetch<'_>,
) -> Result<(Report, Template, extractor::PartitionFacts)> {
    tui::phase(format!("reading {}", input_label(args.path.as_deref())));
    let template = read_input(args.path.as_deref(), &args.to)?;
    let fetched = fetch(args, &template)?;
    let (report, facts) = evaluate(args, &template, &fetched);
    Ok((report, template, facts))
}

/// The network half of the scan.
fn fetch(args: &ScanArgs, template: &Template) -> Result<Fetched> {
    let region = &args.to;
    let client = http::Client::new(Duration::from_secs(args.timeout))?;
    let mut partition = partition::facts(region)?;
    partition.target_account.clone_from(&args.account);
    partition.source_partition = extractor::source_partition(template, &partition);
    let live_mode = args.live || args.profile.is_some() || args.role_arn.is_some();
    // China has public data of its own; the Knowledge MCP server does not cover it.
    let china = partition.target_partition == china::PARTITION;
    tui::phase("fetching public availability data");
    let (listed, tf) = std::thread::scope(|s| {
        let tf = s.spawn(|| {
            (template.format == SourceFormat::TerraformPlan)
                .then(|| terraform::fetch(&client))
                .transpose()
        });
        let listed = if china {
            Ok(true)
        } else {
            knowledge::regions(&client).map(|r| r.contains(region))
        };
        (listed, tf.join().expect("Terraform fetch does not panic"))
    });
    let listed = listed?;
    gate(region, listed, live_mode)?;
    let tf = tf?;
    let mut depth = depth::checks(template, region);
    let checks = checks(template, tf.as_ref());
    // Also for checks with an operation: the service decides when the server does not
    // know the operation.
    let services: BTreeSet<String> = checks
        .iter()
        .filter_map(|c| match c {
            Check::Api { service_id, .. } => Some(service_id.clone()),
            Check::Type(_) => None,
        })
        .collect();
    let needs = knowledge::Needs {
        types: checks.iter().filter_map(type_of).cloned().collect(),
        services: services.clone(),
        operations: checks
            .iter()
            .filter_map(|c| match c {
                Check::Api {
                    service_id,
                    operation: Some(o),
                } => Some(format!("{service_id}+{o}")),
                _ => None,
            })
            .collect(),
        config: depth::needs_config(&depth),
    };
    // The guide pages of the input's services and types, and the pages its rules quote.
    let want = {
        let mapper = crate::type_mapper::TypeMapper::new(tf.as_ref());
        crate::provider::guide::Want {
            prefixes: template
                .resources
                .values()
                .filter_map(|r| match mapper.map(r) {
                    crate::type_mapper::Mapping::Resource { service, .. } => service,
                    _ => None,
                })
                .collect(),
            types: template
                .resources
                .values()
                .flat_map(|r| [r.deployed_type().to_string(), r.resource_type.clone()])
                .collect(),
        }
    };
    let schema_types = schema::types(template, tf.as_ref());
    // Without live mode the target's schemas come from its public bundle, if it has one;
    // the China availability fetch downloads it anyway.
    let bundle_url = (!live_mode && !schema_types.is_empty() && !china)
        .then(|| schema::bundle_url(&partition))
        .flatten();
    let (data, bundle) = std::thread::scope(|s| {
        let bundle = s.spawn(|| {
            bundle_url
                .as_ref()
                .map(|url| schema::fetch_bundle(&client, url, &schema_types, false))
                .transpose()
        });
        let data = provider::fetch_public(
            &client,
            region,
            partition,
            tf,
            listed.then_some(&needs),
            Some(&want),
        );
        (
            data,
            bundle.join().expect("schema bundle fetch does not panic"),
        )
    });
    let (data, bundle) = (data?, bundle?);
    let fetched_at = report::now_utc();
    let mut offered = depth::public_offered(&data.knowledge);
    depth::resolve(&mut depth, &offered, DepthSource::Public);
    let scan = extractor::hazards(template, &data.partition);
    let (live, live_prov, account, mut schemas, schema_denied) = if live_mode {
        let needs = live::Needs {
            registry: checks.iter().any(|c| type_of(c).is_some()),
            services,
            depth: std::mem::take(&mut depth),
            // Also for zone literals: whether a zone index exists in the target decides
            // if a derived zone can replace one.
            zones: scan.env_literals.iter().any(|e| !e.zones.is_empty())
                || scan
                    .hazards
                    .iter()
                    .flat_map(|h| &h.literals)
                    .any(|l| l.kind == extractor::HazardKind::AvailabilityZone),
        };
        tui::phase("checking the target account");
        let mut c = live_checks(args, &data.partition, template, &schema_types, needs)?;
        depth = std::mem::take(&mut c.live.depth);
        offered.extend(std::mem::take(&mut c.live.offered));
        (
            Some(c.live),
            Some(c.provenance),
            Some(c.account),
            c.schemas,
            c.describe_type_denied,
        )
    } else {
        (None, None, None, None, false)
    };
    let bundle = match (bundle, bundle_url, &data.bundle) {
        (Some(s), Some(url), _) => Some((s, url)),
        (_, _, Some((url, zip))) if !live_mode && !schema_types.is_empty() => Some((
            schema::read_bundle(zip, url, Some(&schema_types), false)?,
            url.clone(),
        )),
        _ => None,
    };
    if let Some((s, url)) = bundle {
        schemas = Some((
            schema::SchemaProvenance::new(schema::SchemaSource::Bundle, Some(url), &s),
            s,
        ));
    }
    Ok(Fetched {
        data,
        depth,
        offered,
        schema_types,
        live,
        live_prov,
        account,
        schemas,
        schema_denied,
        fetched_at,
    })
}

/// The half of the scan that reads no source: what `fetched` says about `template`.
fn evaluate(
    args: &ScanArgs,
    template: &Template,
    fetched: &Fetched,
) -> (Report, extractor::PartitionFacts) {
    let region = &args.to;
    let data = &fetched.data;
    let mut facts = data.partition.clone();
    facts.source_partition = extractor::source_partition(template, &facts);
    let mut depth = fetched.depth.clone();
    if let Some((_, s)) = &fetched.schemas {
        for (id, checks) in schema::checks(template, s, data.tf.as_ref()) {
            depth.entry(id).or_default().extend(checks);
        }
    }
    tui::phase("assessing the resources");
    let findings = matcher::assess(
        template,
        &data.knowledge,
        data.tf.as_ref(),
        fetched.live.as_ref(),
        &depth,
    );
    let (guide, user_guide) = deviation::assess(
        template,
        &findings,
        data.guide.as_ref(),
        &data.knowledge,
        &facts,
    );
    let scan = extractor::hazards(template, &facts);
    let provenance = Provenance {
        tool_version: env!("CARGO_PKG_VERSION").into(),
        input: input_label(args.path.as_deref()),
        source_region: args.from.clone(),
        stacks: stacks(template),
        source_format: template.format,
        input_kind: template.kind(),
        target_region: region.clone(),
        target_account: args.account.clone(),
        input_environments: template.envs(),
        partitions_version: partition::VERSION.into(),
        knowledge: data
            .urls
            .as_ref()
            .map(|(url, cfn, products)| KnowledgeProvenance {
                url: url.clone(),
                cloudformation_url: cfn.clone(),
                products_url: products.clone(),
                unknown: data.knowledge.unknown.iter().cloned().collect(),
            }),
        user_guide,
        fetched_at: fetched.fetched_at.clone(),
        terraform: data.tf.as_ref().map(|tf| TerraformProvenance {
            aws_provider_version: tf.aws_version.clone(),
            awscc_provider_version: tf.awscc_version.clone(),
        }),
        live: fetched.live_prov.clone(),
        schemas: fetched.schemas.as_ref().map(|(p, _)| p.clone()),
        schema_types: fetched.schema_types.len(),
        schema_denied: fetched.schema_denied,
        macros: template.macros.clone(),
    };
    let report = report::build(
        provenance,
        findings,
        scan,
        guide,
        template.out_of_scope.clone(),
        &remediation::Context {
            single_region: facts.target_regions == 1,
            target_zones: fetched.live.as_ref().and_then(|l| l.target_zones),
            offered: Some(&fetched.offered),
            facts: Some(&facts),
            account: fetched.account.as_ref(),
            source_region: args.from.as_deref(),
        },
    );
    (report, facts)
}

/// Live mode's reads of the target account.
struct LiveChecks {
    /// Registry, services and depth values.
    live: crate::matcher::Live,
    provenance: live::LiveProvenance,
    account: crate::account::AccountChecks,
    /// The schemas of the input's types, through `DescribeType`.
    schemas: Option<(schema::SchemaProvenance, schema::Schemas)>,
    describe_type_denied: bool,
}

fn live_checks(
    args: &ScanArgs,
    facts: &extractor::PartitionFacts,
    template: &Template,
    schema_types: &BTreeSet<String>,
    needs: live::Needs,
) -> Result<LiveChecks> {
    let caller = aws_call::Caller::new(
        &args.to,
        &facts.target_dns_suffix,
        args.profile.as_deref(),
        args.role_arn.as_deref(),
        Duration::from_secs(args.timeout),
    )?;
    let (l, p) = live::run(&caller, needs)?;
    let account = crate::account::run(
        &caller,
        &args.to,
        &facts.target_partition,
        &p.account_id,
        &crate::account::needs(template),
    );
    let mut schemas = None;
    let mut denied = false;
    if !schema_types.is_empty() {
        // A policy without DescribeType skips the property checks with a warning.
        match schema::fetch_live(&caller, schema_types, false) {
            Ok(s) => {
                schemas = Some((
                    schema::SchemaProvenance::new(schema::SchemaSource::Live, None, &s),
                    s,
                ));
            }
            Err(ScanError::Auth(_)) => denied = true,
            Err(e) => return Err(e),
        }
    }
    Ok(LiveChecks {
        live: l,
        provenance: p,
        account,
        schemas,
        describe_type_denied: denied,
    })
}

/// The input as the summary names it.
fn input_label(path: Option<&str>) -> String {
    match path {
        Some(p) => p.to_string(),
        None if !std::io::stdin().is_terminal() => "stdin".into(),
        None => ".".into(),
    }
}

/// Stacks in a CloudFormation input: CDK ids carry their stack before the last `/`.
fn stacks(t: &Template) -> usize {
    if t.format == SourceFormat::TerraformPlan {
        return 0;
    }
    t.resources
        .keys()
        .map(|id| id.rfind('/').map_or("", |i| &id[..i]))
        .collect::<BTreeSet<_>>()
        .len()
}

/// The input named, piped stdin, or the current directory.
fn read_input(path: Option<&str>, region: &str) -> Result<Template> {
    match path {
        Some(p) => reader::read(p, region),
        None if !std::io::stdin().is_terminal() => {
            let text = reader::read_stdin()?;
            if text.trim().is_empty() {
                reader::read(".", region)
            } else {
                reader::parse_text(&text)
            }
        }
        None => reader::read(".", region),
    }
}

/// What decides each resource of the input.
fn checks(template: &Template, tf: Option<&terraform::TfMaps>) -> Vec<Check> {
    let mapper = TypeMapper::new(tf);
    template
        .resources
        .values()
        .filter_map(|r| match mapper.map(r) {
            Mapping::Resource { check, .. } => Some(check),
            _ => None,
        })
        .collect()
}

fn type_of(c: &Check) -> Option<&String> {
    match c {
        Check::Type(t) => Some(t),
        Check::Api { .. } => None,
    }
}

fn fails(o: report::Outcome, f: FailOn) -> bool {
    match f {
        FailOn::Blocker => o.blocker,
        FailOn::Hazard => o.hazard,
        FailOn::Disputed => o.disputed,
    }
}

fn account_id(s: &str) -> std::result::Result<String, String> {
    extractor::is_account_id(s)
        .then(|| s.to_string())
        .ok_or_else(|| "an account id has 12 digits".into())
}

/// Options `plan` rejects before reading any input.
fn check_plan_args(args: &PlanArgs) -> Result<()> {
    if args.scan.fail_on.is_some() || args.scan.all {
        return Err(ScanError::Input(
            "--fail-on and --all apply to scan, not to plan".into(),
        ));
    }
    Ok(())
}

fn run_plan(args: &PlanArgs) -> Result<i32> {
    check_plan_args(args)?;
    check_regions(args.scan.from.as_deref(), &args.scan.to)?;
    let started = Instant::now();
    tui::start(
        &format!("Planning the move to {}", args.scan.to),
        !args.scan.quiet,
    );
    let assessed = assess(&args.scan).map(|(report, template, facts)| {
        tui::phase("ordering the resources into waves");
        let p = crate::plan::build(&report, &template, &facts, args.scan.from.as_deref());
        (p, report)
    });
    tui::stop();
    let (p, report) = assessed?;
    let json = write_json(
        args.scan.out.as_deref(),
        &output::to_json(&output::plan(&p, &report), args.scan.pretty),
    )?;
    if !args.scan.quiet {
        let run = tui::Run {
            elapsed: Some(started.elapsed()),
            json,
        };
        eprint!(
            "{}",
            crate::summary::plan_summary(&p, &report, tui::Style::for_stderr(), &run)
        );
    }
    Ok(0)
}

/// The arguments of the scan `rewrite` runs on `path`: every option they share.
fn rewrite_scan_args(r: &RewriteArgs, path: &str) -> ScanArgs {
    ScanArgs {
        path: Some(path.into()),
        live: r.live,
        profile: r.profile.clone(),
        role_arn: r.role_arn.clone(),
        out: None,
        all: false,
        pretty: r.pretty,
        fail_on: r.fail_on,
        to: r.to.clone(),
        from: r.from.clone(),
        account: r.account.clone(),
        timeout: r.timeout,
        quiet: true,
    }
}

const SKILL_HINT: &str = "use the esc-preflight agent skill";

/// What `rewrite` rejects before it reads or fetches anything.
fn check_rewrite_args(args: &RewriteArgs) -> Result<()> {
    check_regions(args.from.as_deref(), &args.to)?;
    let input = std::path::Path::new(&args.path);
    if args.path == "-" {
        return Err(ScanError::Input(format!(
            "rewrite reads one template file, not standard input; {SKILL_HINT}"
        )));
    }
    if input.is_dir() {
        return Err(ScanError::Input(format!(
            "{} is a directory; rewrite reads one CloudFormation or AWS SAM template file. For a cdk.out directory or CDK source, {SKILL_HINT}",
            args.path
        )));
    }
    if !input.is_file() {
        return Err(ScanError::Input(format!("{}: no such file", args.path)));
    }
    if same_target(&args.out, input) {
        return Err(ScanError::Input(
            "--out must be a different file than the input: the input is never modified".into(),
        ));
    }
    if let Some(report) = &args.report
        && (same_target(report, input) || same_target(report, &args.out))
    {
        return Err(ScanError::Input(
            "--report must be a different file than the input and --out".into(),
        ));
    }
    if std::fs::symlink_metadata(&args.out).is_ok() && !args.force {
        return Err(ScanError::Input(format!(
            "{} exists; pass --force to replace it",
            args.out.display()
        )));
    }
    Ok(())
}

/// What `rewrite` cannot rewrite once it has read the input.
fn check_rewrite_input(args: &RewriteArgs, t: &Template) -> Result<()> {
    // A single template that CDK synthesized, such as an AWS Solutions template, is
    // rewritten like any other; only an assembly directory is left to the skill.
    if t.format == SourceFormat::TerraformPlan {
        return Err(ScanError::Input(format!(
            "{} is a Terraform plan; rewrite reads CloudFormation or AWS SAM templates. {SKILL_HINT}",
            args.path
        )));
    }
    if !t.macros.is_empty() {
        return Err(ScanError::Input(format!(
            "{} uses the macro {}, which changes the template at deployment, so an edit cannot be checked against what it produces. Rewrite the source of the macro, or {SKILL_HINT}",
            args.path,
            t.macros.join(", ")
        )));
    }
    Ok(())
}

/// `create_dir_all` that records each directory it creates, outermost first. A
/// directory another process makes meanwhile is accepted and not recorded.
fn create_dirs(dir: &std::path::Path, made: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    let missing: Vec<_> = dir
        .ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.exists())
        .collect();
    for d in missing.into_iter().rev() {
        match std::fs::create_dir(d) {
            Ok(()) => made.push(d.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Scans the input, writes the new version and scans that. The data of the one fetch
/// serves both scans.
fn rewrite_run(args: &RewriteArgs, fetch: Fetch<'_>) -> Result<crate::rewrite::Rewrite> {
    check_rewrite_args(args)?;
    let scan = rewrite_scan_args(args, &args.path);
    tui::phase(format!("reading {}", args.path));
    // The one read of the input, bounded as the scan's. The template is read on its
    // own, as a scan of the new file reads it: a manifest next to the input gives the
    // new file no environment.
    let text = reader::read_bounded(std::path::Path::new(&args.path), reader::MAX_INPUT_BYTES)?;
    let template = reader::parse_text(&text)?;
    check_rewrite_input(args, &template)?;
    let fetched = fetch(&scan, &template)?;
    let (report, _) = evaluate(&scan, &template, &fetched);
    tui::phase("rewriting the template");
    let done = crate::rewrite::apply(&text, &report.required_changes)?;
    let out = args.out.to_string_lossy().into_owned();
    let rewritten = reader::parse_text(&done.text).map_err(|e| {
        ScanError::Input(format!(
            "the rewritten template does not parse, so nothing was written ({e})"
        ))
    })?;
    // The rewrite wraps values in Fn::Sub and adds no resource type, property or
    // service, so what was fetched for the input answers for the new version as well.
    let (after, _) = evaluate(&rewrite_scan_args(args, &out), &rewritten, &fetched);
    // Both directories exist before anything is written, so a missing report directory
    // never leaves a template behind on its own. Directories made here are removed again
    // when a later one cannot be made.
    let mut made = Vec::new();
    for path in std::iter::once(&args.out).chain(args.report.as_ref()) {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
            && let Err(e) = create_dirs(dir, &mut made)
        {
            for d in made.iter().rev() {
                let _ = std::fs::remove_dir(d);
            }
            return Err(ScanError::Input(format!(
                "cannot create {}: {e}",
                dir.display()
            )));
        }
    }
    replace_file(&args.out, &done.text)
        .map_err(|e| ScanError::Input(format!("cannot write {out}: {e}")))?;
    Ok(crate::rewrite::Rewrite {
        input: args.path.clone(),
        out,
        report,
        after,
        applied: done.applied,
        skipped: done.skipped,
    })
}

fn run_rewrite(args: &RewriteArgs) -> Result<i32> {
    let started = Instant::now();
    tui::start(&format!("Rewriting for {}", args.to), !args.quiet);
    let rewritten = rewrite_run(args, &fetch);
    tui::stop();
    let r = rewritten?;
    let json = write_json(
        args.report.as_deref(),
        &output::to_json(&output::rewrite(&r), args.pretty),
    )?;
    if !args.quiet {
        let run = tui::Run {
            elapsed: Some(started.elapsed()),
            json,
        };
        eprint!(
            "{}",
            crate::summary::rewrite_summary(&r, tui::Style::for_stderr(), &run)
        );
    }
    Ok(match args.fail_on {
        Some(f) if fails(r.after.outcome, f) => 2,
        _ => 0,
    })
}

fn run_compare(args: &CompareArgs) -> Result<i32> {
    let started = Instant::now();
    tui::start(
        &format!("Comparing {} with {}", args.from, args.to),
        !args.quiet,
    );
    let compared = compare(args);
    tui::stop();
    let c = compared?;
    let json = write_json(
        args.out.as_deref(),
        &output::to_json(&output::compare(&c), args.pretty),
    )?;
    if !args.quiet {
        let run = tui::Run {
            elapsed: Some(started.elapsed()),
            json,
        };
        eprint!(
            "{}",
            crate::summary::compare_summary(&c, tui::Style::for_stderr(), &run)
        );
    }
    Ok(0)
}

fn compare(args: &CompareArgs) -> Result<crate::compare::Comparison> {
    use crate::compare::{self, CompareProvenance};
    if args.from == args.to {
        return Err(ScanError::Input(
            "--from and --to name the same Region".into(),
        ));
    }
    let (from_facts, to_facts) = (partition::facts(&args.from)?, partition::facts(&args.to)?);
    let client = http::Client::new(Duration::from_secs(args.timeout))?;
    let live_mode = args.live || args.profile.is_some() || args.role_arn.is_some();
    if args.properties && !live_mode {
        return Err(ScanError::Input(
            "--properties reads the --to Region's schemas from the account and needs --live, --profile or --role-arn".into(),
        ));
    }
    let (from_cn, to_cn) = (
        from_facts.target_partition == china::PARTITION,
        to_facts.target_partition == china::PARTITION,
    );
    let listed = if from_cn && to_cn {
        BTreeSet::new()
    } else {
        knowledge::regions(&client)?
    };
    let (from_url, to_url) = (
        schema::bundle_url(&from_facts),
        schema::bundle_url(&to_facts),
    );
    // China has no product data, whatever the Region list says.
    let (from_products, to_products) = (
        !from_cn && listed.contains(&args.from),
        !to_cn && listed.contains(&args.to),
    );
    let scope = compare::scope(
        &args.from,
        &args.to,
        &compare::Sources {
            from_listed: from_products || from_cn,
            to_listed: to_products || to_cn,
            from_products,
            to_products,
            live: live_mode,
            properties: args.properties,
            from_bundle: from_url.is_some(),
            to_bundle: to_url.is_some(),
        },
    )
    .map_err(ScanError::Input)?;
    tui::phase(format!("fetching {} and {}", args.from, args.to));
    let all = knowledge::Needs {
        config: true,
        ..knowledge::Needs::default()
    };
    // Regions outside China come from one availability fetch, China Regions from their
    // schema bundle; property bundles of the others download alongside.
    let mut regions: Vec<&str> = Vec::new();
    if !from_cn {
        regions.push(&args.from);
    }
    if !to_cn && to_products {
        regions.push(&args.to);
    }
    let to_bundle = scope.to_schemas == Some(schema::SchemaSource::Bundle);
    let (avail, from_china, to_china, from_zip, to_zip, cn_guide) = std::thread::scope(|s| {
        let cg = s.spawn(|| {
            (from_cn || to_cn)
                .then(|| {
                    crate::provider::guide::fetch(&client, &crate::provider::guide::CHINA, None)
                })
                .transpose()
        });
        let fc = s.spawn(|| {
            from_cn
                .then(|| china::fetch(&client, &from_facts, None))
                .transpose()
        });
        let tc = s.spawn(|| {
            to_cn
                .then(|| china::fetch(&client, &to_facts, None))
                .transpose()
        });
        let fz = s.spawn(|| {
            from_url
                .as_ref()
                .filter(|_| !from_cn && scope.to_schemas.is_some())
                .map(|u| client.get_bytes(u))
                .transpose()
        });
        let tz = s.spawn(|| {
            to_url
                .as_ref()
                .filter(|_| !to_cn && to_bundle)
                .map(|u| client.get_bytes(u))
                .transpose()
        });
        let avail = (!regions.is_empty())
            .then(|| provider::availability(&client, &regions, &all))
            .transpose();
        let join = "compare fetch does not panic";
        (
            avail,
            fc.join().expect(join),
            tc.join().expect(join),
            fz.join().expect(join),
            tz.join().expect(join),
            cg.join().expect(join),
        )
    });
    let (avail, from_china, to_china, cn_guide) = (avail?, from_china?, to_china?, cn_guide?);
    let (from_zip, to_zip) = (from_zip?, to_zip?);
    let cfn_url = avail.as_ref().map(|a| a.cfn_url.to_string());
    let products_url = avail.as_ref().map(|a| a.products_url.to_string());
    let mut fetched = avail.map(|a| a.regions).unwrap_or_default();
    // A China Region's registered types narrowed by the AWS China User Guide, as in scan.
    let china_side = |c: &china::China, region: &str| {
        let mut k = c.knowledge.clone();
        if let (Some(g), Some(name)) = (&cn_guide, partition::region_name(region)) {
            provider::narrow_to_guide(&mut k, g, &name, &c.offered);
        }
        k
    };
    let to = match &to_china {
        Some(c) => china_side(c, &args.to),
        None if !to_cn && to_products => fetched.pop().unwrap_or_default(),
        None => knowledge::Knowledge::default(),
    };
    let from = match &from_china {
        Some(c) => china_side(c, &args.from),
        None => fetched.pop().unwrap_or_default(),
    };
    let fetched_at = report::now_utc();
    let caller = live_mode
        .then(|| {
            aws_call::Caller::new(
                &args.to,
                &to_facts.target_dns_suffix,
                args.profile.as_deref(),
                args.role_arn.as_deref(),
                Duration::from_secs(args.timeout),
            )
        })
        .transpose()?;
    if caller.is_some() {
        tui::phase(format!("reading the {} registry", args.to));
    }
    let (to_types, live_account_id) = match &caller {
        Some(c) => {
            let (account, _) = live::identity(c)?;
            (live::registry_types(c)?, Some(account))
        }
        None => (compare::available_types(&to), None),
    };
    let from_types = compare::available_types(&from);
    let shared: BTreeSet<String> = from_types.intersection(&to_types).cloned().collect();
    let zip_of = |china: &Option<china::China>, zip: Option<Vec<u8>>| match china {
        Some(c) => c.bundle.clone(),
        None => zip,
    };
    let (from_zip, to_zip) = (zip_of(&from_china, from_zip), zip_of(&to_china, to_zip));
    let mut from_prov = None;
    let mut schemas = None;
    if let (Some(url), Some(source), Some(zip)) = (&from_url, scope.to_schemas, &from_zip) {
        let a = schema::read_bundle(zip, url, Some(&shared), true)?;
        from_prov = Some(schema::SchemaProvenance::new(
            schema::SchemaSource::Bundle,
            Some(url.clone()),
            &a,
        ));
        // The scope reads live schemas only in live mode, a bundle only where one exists.
        let (b, url) = match (&caller, source, &to_zip, &to_url) {
            (Some(c), schema::SchemaSource::Live, ..) => {
                tui::phase(format!(
                    "reading {} resource schemas, takes minutes",
                    shared.len()
                ));
                (schema::fetch_live(c, &shared, true)?, None)
            }
            (_, _, Some(zip), Some(u)) => (
                schema::read_bundle(zip, u, Some(&shared), true)?,
                Some(u.clone()),
            ),
            _ => {
                return Err(ScanError::DataSource(format!(
                    "no schemas for {} were read",
                    args.to
                )));
            }
        };
        schemas = Some((a, schema::SchemaProvenance::new(source, url, &b), b));
    }
    let diff = compare::diff(
        &from,
        &to,
        &to_types,
        schemas.as_ref().map(|(a, _, b)| (a, b)),
    );
    Ok(compare::build(
        &args.from,
        &args.to,
        CompareProvenance {
            tool_version: env!("CARGO_PKG_VERSION").into(),
            cloudformation_url: cfn_url,
            products_url,
            china_bundle_urls: [&from_china, &to_china]
                .into_iter()
                .flatten()
                .map(|c| c.bundle_url.clone())
                .collect(),
            fetched_at,
            live_account_id,
            from_schemas: from_prov,
            compared_types: schemas.as_ref().map_or(0, |(a, _, b)| {
                a.keys().filter(|t| b.contains_key(*t)).count()
            }),
            to_schemas: schemas.map(|(_, p, _)| p),
        },
        diff,
        scope,
    ))
}

/// Without Knowledge MCP data for the target, only live mode can decide.
fn gate(region: &str, listed: bool, live_mode: bool) -> Result<()> {
    if listed || live_mode {
        return Ok(());
    }
    Err(ScanError::Input(knowledge::unlisted(region)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// What the recorded public data says about `template`, without any request.
    fn offline(template: &Template) -> Fetched {
        let data = crate::report::tests::data();
        let mut depth = depth::checks(template, &data.partition.target_region);
        let offered = depth::public_offered(&data.knowledge);
        depth::resolve(&mut depth, &offered, DepthSource::Public);
        Fetched {
            schema_types: schema::types(template, data.tf.as_ref()),
            data,
            depth,
            offered,
            live: None,
            live_prov: None,
            account: None,
            schemas: None,
            schema_denied: false,
            fetched_at: "1970-01-01T00:00:00Z".into(),
        }
    }

    fn scan_args(path: &str) -> ScanArgs {
        let Command::Scan(a) = Cli::try_parse_from(["esc-preflight", "scan", path])
            .unwrap()
            .command
        else {
            panic!("scan");
        };
        a
    }

    #[test]
    fn a_scan_fetches_once() {
        let dir = std::env::temp_dir().join(format!("esc-preflight-fetch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("t.json");
        std::fs::write(&file, crate::test_inputs::SAMPLE_TEMPLATE).unwrap();
        let fetches = Cell::new(0);
        let count = |_: &ScanArgs, t: &Template| {
            fetches.set(fetches.get() + 1);
            Ok(offline(t))
        };
        let args = scan_args(file.to_str().unwrap());
        let (report, ..) = assess_with(&args, &count).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(fetches.get(), 1);
        assert!(!report.required_changes.is_empty());
    }

    #[test]
    fn errors_quoting_the_input_print_no_control_characters() {
        let e = reader::parse_text(r#"{"Resources":{"Ev\u001b]0;TITLE\u0007il":{}}}"#)
            .unwrap_err()
            .to_string();
        assert!(e.contains('\u{1b}'), "the message quotes the id");
        let shown = printable(&format!("{e}\nnext line"));
        assert!(
            !shown.chars().any(|c| c.is_control() && c != '\n'),
            "{shown:?}"
        );
        assert!(shown.ends_with("\nnext line"), "{shown:?}");
    }

    #[cfg(unix)]
    #[test]
    fn out_replaces_a_symlink_instead_of_writing_through_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-scratch/out");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.join("report.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        write_json(Some(&link), "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(!std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "{}");
        // An existing report keeps its mode.
        std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_json(Some(&link), "[]").unwrap();
        let meta = std::fs::metadata(&link).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            2,
            "no temp file left"
        );
        std::fs::remove_dir_all(dir).unwrap();
        // A device is written to, not replaced.
        write_json(Some(std::path::Path::new("/dev/null")), "{}").unwrap();
        assert!(!std::fs::symlink_metadata("/dev/null").unwrap().is_file());
    }

    /// `--out /dev/stdout > file` reaches the file through a link; it is recognised by
    /// the file it points at, while a link to any other file is still replaced.
    #[cfg(unix)]
    #[test]
    fn a_link_to_the_same_file_is_recognised() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-scratch/same");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::write(&a, "").unwrap();
        std::fs::write(&b, "").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let via_link = std::fs::metadata(&link).unwrap();
        assert!(same_file(&via_link, &std::fs::metadata(&a).unwrap()));
        assert!(!same_file(&via_link, &std::fs::metadata(&b).unwrap()));
        assert_eq!(std_stream(&via_link), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A pipe is written to, not replaced.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pipe_is_written_through() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let (mut r, w) = std::io::pipe().unwrap();
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", w.as_raw_fd()));
        assert!(is_stream(&std::fs::metadata(&path).unwrap()));
        replace_file(&path, "{\"a\":1}").unwrap();
        drop(w);
        let mut got = String::new();
        r.read_to_string(&mut got).unwrap();
        assert_eq!(got, "{\"a\":1}");
    }

    /// `/proc/self/fd/1` and `/proc/self/fd/2` are this process's stdout and stderr.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_own_standard_streams_are_recognised() {
        let m = |p: &str| std::fs::metadata(p).unwrap();
        assert_eq!(std_stream(&m("/proc/self/fd/1")), Some(StdStream::Out));
        // Under the test harness both may be the same terminal or pipe.
        assert!(std_stream(&m("/proc/self/fd/2")).is_some());
    }

    /// An existing report in a directory that takes no new file is rewritten in place;
    /// a link there is refused, never written through.
    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_keeps_its_report_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/test-scratch/ro");
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let report = dir.join("report.json");
        std::fs::write(&report, "old").unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root ignores the mode; the case cannot be shown then.
        if std::fs::write(dir.join("probe"), "").is_err() {
            write_json(Some(&report), "{}").unwrap();
            assert_eq!(std::fs::read_to_string(&report).unwrap(), "{}");
            assert!(write_json(Some(&link), "{}").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fail_on_reads_its_outcome_category() {
        let o = report::Outcome {
            blocker: false,
            hazard: true,
            disputed: false,
        };
        assert!(fails(o, FailOn::Hazard));
        assert!(!fails(o, FailOn::Blocker) && !fails(o, FailOn::Disputed));
    }

    #[test]
    fn compare_rejects_one_region_before_any_request() {
        let Command::Compare(c) = Cli::try_parse_from([
            "esc-preflight",
            "compare",
            "--from",
            "eu-west-1",
            "--to",
            "eu-west-1",
        ])
        .unwrap()
        .command
        else {
            panic!("compare");
        };
        assert!(
            compare(&c)
                .unwrap_err()
                .to_string()
                .contains("the same Region")
        );
    }

    #[test]
    fn compare_properties_needs_live_mode() {
        let Command::Compare(c) = Cli::try_parse_from([
            "esc-preflight",
            "compare",
            "--from",
            "eu-west-1",
            "--to",
            "eusc-de-east-1",
            "--properties",
        ])
        .unwrap()
        .command
        else {
            panic!("compare");
        };
        assert!(compare(&c).unwrap_err().to_string().contains("--profile"));
    }

    /// Rejected before any input is read or any host contacted.
    #[test]
    fn plan_rejects_scan_only_options_and_a_same_region_move() {
        let check = |args: &[&str]| {
            let Command::Plan(p) = Cli::try_parse_from(args).unwrap().command else {
                panic!("plan");
            };
            check_plan_args(&p).map_err(|e| e.to_string())
        };
        let scan_only = "--fail-on and --all apply to scan, not to plan";
        for args in [
            &["esc-preflight", "plan", "--fail-on", "blocker"][..],
            &["esc-preflight", "plan", "--all"],
        ] {
            assert!(check(args).unwrap_err().contains(scan_only), "{args:?}");
        }
        let same = [
            "esc-preflight",
            "plan",
            "--from",
            "eu-west-1",
            "--to",
            "eu-west-1",
        ];
        let Command::Plan(p) = Cli::try_parse_from(same).unwrap().command else {
            panic!("plan");
        };
        assert!(
            check_regions(p.scan.from.as_deref(), &p.scan.to)
                .unwrap_err()
                .to_string()
                .contains("the same Region")
        );
        assert!(check(&["esc-preflight", "plan", "--from", "eu-central-1"]).is_ok());
    }

    #[test]
    fn a_region_without_knowledge_data_needs_live_mode() {
        let e = gate("cn-north-1", false, false).unwrap_err();
        assert_eq!(e.exit_code(), 1);
        assert!(e.to_string().contains("--profile"));
        assert!(gate("cn-north-1", false, true).is_ok());
        assert!(gate("eu-west-1", true, false).is_ok());
    }

    fn rewrite_args(args: &[&str]) -> RewriteArgs {
        let mut argv = vec!["esc-preflight", "rewrite"];
        argv.extend(args);
        let Command::Rewrite(a) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("rewrite");
        };
        a
    }

    fn fixture(name: &str) -> String {
        format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// A directory of its own for one test, removed with the value.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("esc-preflight-{name}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `rewrite` on a fixture, offline: the run and the file it wrote.
    fn rewritten(fixture_name: &str, extra: &[&str]) -> (crate::rewrite::Rewrite, String) {
        let dir = Scratch::new(&format!("rewrite-{}", fixture_name.replace('.', "-")));
        let out = dir.file("out.yaml");
        let mut argv = vec![fixture(fixture_name), "--out".into(), out.clone()];
        argv.extend(extra.iter().map(|a| a.to_string()));
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let r = rewrite_run(&rewrite_args(&argv), &|_, t| Ok(offline(t))).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        (r, text)
    }

    fn golden(file: &str, actual: &str) {
        let path = fixture(file);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).unwrap();
        }
        let expected =
            std::fs::read_to_string(&path).expect("golden file exists; run with UPDATE_GOLDEN=1");
        assert_eq!(actual, expected, "{file}");
    }

    #[test]
    fn a_rewrite_fetches_as_often_as_a_scan() {
        let fetches = Cell::new(0);
        let count = |_: &ScanArgs, t: &Template| {
            fetches.set(fetches.get() + 1);
            Ok(offline(t))
        };
        let path = fixture("rewrite-template.yaml");
        assess_with(&scan_args(&path), &count).unwrap();
        let scan_fetches = fetches.replace(0);
        let dir = Scratch::new("fetches");
        let args = rewrite_args(&[&path, "--out", &dir.file("out.yaml")]);
        rewrite_run(&args, &count).unwrap();
        assert_eq!(scan_fetches, 1);
        assert_eq!(fetches.get(), scan_fetches);
    }

    #[test]
    fn the_rewrite_matches_its_golden_file_and_leaves_no_fix() {
        let input = std::fs::read_to_string(fixture("rewrite-template.yaml")).unwrap();
        let (r, text) = rewritten("rewrite-template.yaml", &["--from", "eu-central-1"]);
        golden("rewrite.golden.yaml", &text);
        assert!(text.contains("# A service written for eu-central-1."));
        assert!(text.contains("# basic logging"));
        assert!(r.skipped.is_empty(), "{:?}", r.skipped);
        assert!(
            r.after
                .required_changes
                .iter()
                .all(|c| c.tier != remediation::Tier::Fix),
            "{:?}",
            r.after.required_changes
        );
        // The input is never modified.
        let again = std::fs::read_to_string(fixture("rewrite-template.yaml")).unwrap();
        assert_eq!(input, again);
    }

    #[test]
    fn from_makes_the_source_region_a_fix_without_another_option() {
        let region = |extra: &[&str]| {
            let (r, text) = rewritten("rewrite-template.yaml", extra);
            (r.applied.len(), text)
        };
        let (without, text) = region(&[]);
        assert!(text.contains("DEPLOY_REGION: eu-central-1"), "{text}");
        let (with, text) = region(&["--from", "eu-central-1"]);
        assert!(text.contains("DEPLOY_REGION: !Ref AWS::Region"), "{text}");
        assert!(with > without);
    }

    #[test]
    fn rewrite_passes_every_shared_option_to_the_scan() {
        let r = rewrite_args(&[
            "t.yaml",
            "--out",
            "o.yaml",
            "--live",
            "--profile",
            "p",
            "--role-arn",
            "arn:aws-eusc:iam::111122223333:role/r",
            "--to",
            "eusc-de-east-1",
            "--from",
            "eu-west-1",
            "--account",
            "111122223333",
            "--timeout",
            "7",
            "--fail-on",
            "hazard",
            "--pretty",
        ]);
        let s = rewrite_scan_args(&r, "x.yaml");
        assert_eq!(s.path.as_deref(), Some("x.yaml"));
        assert!(s.live && s.pretty && s.quiet && !s.all);
        assert_eq!(s.profile.as_deref(), Some("p"));
        assert_eq!(
            s.role_arn.as_deref(),
            Some("arn:aws-eusc:iam::111122223333:role/r")
        );
        assert_eq!(s.to, "eusc-de-east-1");
        assert_eq!(s.from.as_deref(), Some("eu-west-1"));
        assert_eq!(s.account.as_deref(), Some("111122223333"));
        assert_eq!(s.timeout, 7);
        assert_eq!(s.fail_on, Some(FailOn::Hazard));
        assert!(s.out.is_none());
    }

    #[test]
    fn rewrite_rejects_what_is_not_one_template_file() {
        let dir = Scratch::new("rejects");
        let out = dir.file("out.yaml");
        let err = |input: &str| {
            let args = rewrite_args(&[input, "--out", &out]);
            rewrite_run(&args, &|_, t| Ok(offline(t)))
                .err()
                .unwrap()
                .to_string()
        };
        for input in ["-", &dir.0.to_string_lossy(), &fixture("cdk.out")] {
            let e = err(input);
            assert!(e.contains("agent skill"), "{input}: {e}");
        }
        let plan = err(&fixture("tf-plan.json"));
        assert!(
            plan.contains("Terraform") && plan.contains("agent skill"),
            "{plan}"
        );
        std::fs::write(
            dir.file("macro.yaml"),
            "Transform: MyMacro\nResources:\n  B:\n    Type: AWS::S3::Bucket\n",
        )
        .unwrap();
        assert!(err(&dir.file("macro.yaml")).contains("macro MyMacro"));
        assert!(!std::path::Path::new(&out).exists());
    }

    #[test]
    fn rewrite_rejects_the_input_as_output_and_an_existing_output() {
        let dir = Scratch::new("outputs");
        let input = dir.file("t.yaml");
        std::fs::write(&input, "Resources: {}\n").unwrap();
        let check = |extra: &[&str]| {
            let mut argv = vec![input.as_str(), "--out"];
            argv.extend(extra);
            check_rewrite_args(&rewrite_args(&argv))
                .unwrap_err()
                .to_string()
        };
        assert!(check(&[&input]).contains("different file"));
        let existing = dir.file("existing.yaml");
        std::fs::write(&existing, "x").unwrap();
        assert!(check(&[&existing]).contains("--force"));
        let forced = rewrite_args(&[&input, "--out", &existing, "--force"]);
        assert!(check_rewrite_args(&forced).is_ok());
    }

    #[test]
    fn rewrite_never_writes_the_input_through_a_link_or_a_report() {
        let dir = Scratch::new("links");
        let input = dir.file("t.yaml");
        std::fs::write(&input, "Resources: {}\n").unwrap();
        let hard = dir.file("hard.yaml");
        std::fs::hard_link(&input, &hard).unwrap();
        let out = dir.file("out.yaml");
        let check = |extra: &[&str]| {
            let mut argv = vec![input.as_str(), "--force"];
            argv.extend(extra);
            check_rewrite_args(&rewrite_args(&argv))
                .unwrap_err()
                .to_string()
        };
        assert!(check(&["--out", &hard]).contains("different file"));
        assert!(check(&["--out", &out, "--report", &input]).contains("--report must"));
        assert!(check(&["--out", &out, "--report", &hard]).contains("--report must"));
        assert!(check(&["--out", &out, "--report", &out]).contains("--report must"));
        assert!(
            check(&["--out", &out, "--report", &dir.file("./out.yaml")]).contains("--report must")
        );
        #[cfg(unix)]
        {
            let soft = dir.file("soft.yaml");
            std::os::unix::fs::symlink(&input, &soft).unwrap();
            assert!(check(&["--out", &soft]).contains("different file"));
            assert!(check(&["--out", &out, "--report", &soft]).contains("--report must"));
            // A link to nothing is an existing path as well.
            let dangling = dir.file("dangling.yaml");
            std::os::unix::fs::symlink(dir.file("nothing"), &dangling).unwrap();
            let args = rewrite_args(&[&input, "--out", &dangling]);
            assert!(
                check_rewrite_args(&args)
                    .unwrap_err()
                    .to_string()
                    .contains("--force")
            );
        }
        // A directory that does not exist yet: the paths are compared as written.
        let new = dir.file("nd/x.yaml");
        assert!(check(&["--out", &new, "--report", &new]).contains("--report must"));
        #[cfg(unix)]
        {
            // The same new path reached through a link to an existing directory, also
            // with `..` after the link, which the system resolves from the link's target.
            std::fs::create_dir_all(dir.file("a/b")).unwrap();
            std::os::unix::fs::symlink(dir.file("a/b"), dir.file("sl")).unwrap();
            let via = dir.file("sl/nd/x.yaml");
            let direct = dir.file("a/b/nd/x.yaml");
            assert!(check(&["--out", &via, "--report", &direct]).contains("--report must"));
            let up = dir.file("sl/../nd/y.yaml");
            let target = dir.file("a/nd/y.yaml");
            assert!(check(&["--out", &up, "--report", &target]).contains("--report must"));
        }
        let fine = rewrite_args(&[&input, "--out", &out, "--report", &dir.file("r.json")]);
        assert!(check_rewrite_args(&fine).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn rewrite_replaces_a_link_at_out_and_leaves_what_it_pointed_to() {
        let dir = Scratch::new("replace");
        let target = dir.file("other.yaml");
        std::fs::write(&target, "other\n").unwrap();
        let link = dir.file("link.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let path = fixture("rewrite-template.yaml");
        let args = rewrite_args(&[&path, "--out", &link, "--force", "--from", "eu-central-1"]);
        rewrite_run(&args, &|_, t| Ok(offline(t))).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "other\n");
        assert!(!std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(
            std::fs::read_to_string(&link)
                .unwrap()
                .contains("!Ref AWS::Region")
        );
    }

    #[test]
    fn the_report_directory_is_created_before_the_template_is_written() {
        let dir = Scratch::new("reportdir");
        let path = fixture("rewrite-template.yaml");
        let out = dir.file("o/t.yaml");
        let report = dir.file("r/new/rep.json");
        let args = rewrite_args(&[&path, "--out", &out, "--report", &report]);
        rewrite_run(&args, &|_, t| Ok(offline(t))).unwrap();
        assert!(std::path::Path::new(&out).is_file());
        assert!(std::path::Path::new(&report).parent().unwrap().is_dir());
        // A report directory that cannot be made: the template's new directory goes too.
        std::fs::write(dir.file("blk"), "").unwrap();
        let out = dir.file("o2/t.yaml");
        let report = dir.file("blk/x/rep.json");
        let args = rewrite_args(&[&path, "--out", &out, "--report", &report]);
        assert!(rewrite_run(&args, &|_, t| Ok(offline(t))).is_err());
        assert!(!std::path::Path::new(&dir.file("o2")).exists());
    }

    #[test]
    fn new_directories_of_a_relative_path_are_made_and_recorded() {
        let top = PathBuf::from(format!("esc-preflight-rel-{}", std::process::id()));
        let mut made = Vec::new();
        let made_ok = create_dirs(&top.join("a"), &mut made);
        let a_is_dir = top.join("a").is_dir();
        let _ = std::fs::remove_dir_all(&top);
        made_ok.unwrap();
        assert!(a_is_dir);
        assert_eq!(made, [top.clone(), top.join("a")]);
    }

    #[test]
    fn a_template_next_to_a_cdk_manifest_is_rewritten_as_a_scan_of_the_copy_reads_it() {
        let (r, text) = rewritten(
            "cdk.out/AppStack.template.json",
            &["--from", "eu-central-1"],
        );
        // The manifest names eu-central-1 as the environment; the copy has no manifest.
        assert!(r.applied.iter().any(|a| a.path == "Properties.BucketName"));
        assert!(
            r.after
                .required_changes
                .iter()
                .all(|c| c.tier != remediation::Tier::Fix),
            "{:?}",
            r.after.required_changes
        );
        let dir = Scratch::new("copy");
        let copy = dir.file("copy.json");
        std::fs::write(&copy, &text).unwrap();
        let mut scan = scan_args(&copy);
        scan.from = Some("eu-central-1".into());
        let (plain, ..) = assess_with(&scan, &|_, t| Ok(offline(t))).unwrap();
        assert_eq!(
            serde_json::to_string(&plain.required_changes).unwrap(),
            serde_json::to_string(&r.after.required_changes).unwrap(),
            "the rewrite's own scan agrees with a scan of the written file"
        );
    }

    #[test]
    fn a_hint_suggests_from_when_region_literals_are_only_proposals() {
        let summary = |extra: &[&str]| {
            let (r, _) = rewritten("rewrite-template.yaml", extra);
            let run = tui::Run {
                elapsed: None,
                json: tui::Destination::Nowhere,
            };
            crate::summary::rewrite_summary(&r, tui::Style::default(), &run)
        };
        assert!(summary(&[]).contains("`--from <region>`"));
        assert!(!summary(&["--from", "eu-central-1"]).contains("--from <region>"));
    }

    #[test]
    fn the_rewrite_report_matches_its_schema_and_golden_file() {
        let (mut r, _) = rewritten("rewrite-skips-template.yaml", &["--from", "eu-central-1"]);
        // The files of the test run sit in a scratch directory.
        r.input = "template.yaml".into();
        r.out = "template.esc.yaml".into();
        // Golden files name no release.
        r.report.data_provenance.tool_version = "test".into();
        r.after.data_provenance.tool_version = "test".into();
        let out = output::rewrite(&r);
        let json = output::to_json(&out, true);
        let schema = crate::report::tests::output_schema::<output::RewriteOut>();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut errors = Vec::new();
        crate::report::tests::schema_errors(&value, &schema, &schema, "", &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        golden("rewrite-report.golden.json", &json);
        assert!(!json.contains("null") && !json.contains("[]"), "{json}");
        let compact = output::to_json(&out, false);
        assert_eq!(compact.lines().count(), 1);
        // One entry per decision and reason, not one per edit.
        let skips: Vec<_> = out
            .skipped
            .iter()
            .filter_map(|g| g.reason.as_deref())
            .collect();
        // A `Description` is free text: the scan no longer reports it, so it is not skipped.
        assert!(!skips.contains(&"free text"), "{skips:?}");
        assert!(
            skips.iter().any(|s| s.contains("block scalar")),
            "{skips:?}"
        );
        assert_eq!(out.summary.applied, r.applied.len());
        assert_eq!(out.summary.skipped + out.summary.flagged, r.skipped.len());
    }

    #[test]
    fn the_rewrite_summary_matches_its_golden_files_and_fits_72_columns() {
        let (mut r, _) = rewritten("rewrite-skips-template.yaml", &["--from", "eu-central-1"]);
        r.input = "template.yaml".into();
        r.out = "template.esc.yaml".into();
        // Golden files name no release.
        r.report.data_provenance.tool_version = "test".into();
        r.after.data_provenance.tool_version = "test".into();
        let run = tui::Run {
            elapsed: None,
            json: tui::Destination::File("rewrite.json".into()),
        };
        for (unicode, suffix) in [(true, "unicode"), (false, "ascii")] {
            let style = tui::Style {
                unicode,
                width: 72,
                ..tui::Style::default()
            };
            let text = crate::summary::rewrite_summary(&r, style, &run);
            golden(&format!("rewrite-summary.{suffix}.golden.txt"), &text);
            assert!(text.lines().all(|l| tui::width(l) <= 72), "{text}");
            assert!(unicode || text.is_ascii(), "{text}");
            assert!(!text.contains('\u{1b}'), "no color without a terminal");
        }
    }

    #[test]
    fn a_single_template_with_cdk_metadata_reads_as_cloudformation_in_the_summary() {
        let (mut r, _) = rewritten("rewrite-cdk-metadata-template.yaml", &[]);
        r.input = "template.yaml".into();
        r.out = "template.esc.yaml".into();
        let run = tui::Run {
            elapsed: None,
            json: tui::Destination::File("rewrite.json".into()),
        };
        let text = crate::summary::rewrite_summary(&r, tui::Style::default(), &run);
        assert!(text.contains("CloudFormation template"), "{text}");
        assert!(text.contains("${AWS::Region}"), "{text}");
        assert!(
            !text.contains("CDK assembly") && !text.contains("${Aws."),
            "{text}"
        );
    }

    #[test]
    fn long_names_wrap_instead_of_being_cut() {
        let (mut r, _) = rewritten("rewrite-skips-template.yaml", &["--from", "eu-central-1"]);
        let long = format!("{}/template.yaml", "a-long-directory-name".repeat(6));
        r.input.clone_from(&long);
        r.out = long.replace("template", "template.esc");
        let run = tui::Run {
            elapsed: None,
            json: tui::Destination::File(long.replace("template.yaml", "rewrite.json")),
        };
        for width in [72, 100] {
            let style = tui::Style {
                width,
                ..tui::Style::default()
            };
            let text = crate::summary::rewrite_summary(&r, style, &run);
            assert!(text.lines().all(|l| tui::width(l) <= width), "{text}");
            let flat: String = text
                .lines()
                .map(|l| l.trim_matches(|c| c == '|' || c == ' '))
                .collect();
            assert!(flat.contains(&r.out), "the output path is whole: {text}");
            assert!(flat.contains(&long), "the input path is whole: {text}");
            assert!(!text.contains('~'), "nothing is cut: {text}");
        }
    }

    /// Rewrites a public AWS Solutions template against the live sources. Run with
    /// `cargo test -- --ignored`.
    #[test]
    #[ignore = "network"]
    fn live_rewrite_of_an_aws_solutions_template() -> std::result::Result<(), String> {
        const URL: &str = "https://solutions-reference.s3.amazonaws.com/serverless-image-handler/latest/serverless-image-handler.template";
        let text = reqwest::blocking::get(URL)
            .and_then(reqwest::blocking::Response::error_for_status)
            .and_then(reqwest::blocking::Response::text)
            .map_err(|e| format!("cannot download {URL}: {e}"))?;
        let dir = Scratch::new("solutions");
        let (input, out) = (dir.file("solution.template"), dir.file("out.template"));
        std::fs::write(&input, text).map_err(|e| e.to_string())?;
        let args = rewrite_args(&[&input, "--out", &out, "--from", "eu-west-1", "--quiet"]);
        let r = rewrite_run(&args, &fetch).map_err(|e| format!("rewrite failed: {e}"))?;
        if r.applied.is_empty() {
            return Err(format!("no edit was applied to {URL}"));
        }
        let written = std::fs::read_to_string(&out).map_err(|e| e.to_string())?;
        serde_json::from_str::<serde_json::Value>(&written)
            .map_err(|e| format!("the new template is not valid JSON: {e}"))?;
        Ok(())
    }
}
