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
    name = "preflight-cli",
    version,
    about = "Checks CloudFormation, AWS SAM, CDK and Terraform code for the AWS European Sovereign Cloud (ESC) or another Region or partition: what breaks there, why, and the fixes that are safe to apply.",
    after_help = MAIN_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Scan CloudFormation templates, CDK cloud assemblies and Terraform plans, or the directories they are in.
    #[command(after_help = SCAN_HELP)]
    Scan(ScanArgs),
    /// Plan the move: how each resource reaches the target, in waves.
    #[command(after_help = PLAN_HELP)]
    Plan(PlanArgs),
    /// Compare two Regions: what --from offers that --to does not.
    #[command(after_help = COMPARE_HELP)]
    Compare(CompareArgs),
    /// Write the IaC of an AWS account (preview): the templates of its stacks, and one
    /// template and CDK stack per workload for the resources no stack manages.
    #[command(after_help = DISCOVER_HELP)]
    Discover(DiscoverArgs),
}

#[derive(Debug, clap::Args)]
struct DiscoverArgs {
    /// The Region to read, where the workload runs today.
    #[arg(long)]
    from: String,
    /// The new or empty directory to write the templates and `discovery.json` to.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
    /// AWS profile for the account to read; default the default credential chain.
    #[arg(long)]
    profile: Option<String>,
    /// Role to assume in the account to read, on top of the profile or default
    /// credentials.
    #[arg(long)]
    role_arn: Option<String>,
    /// Only stacks that carry this tag, `KEY` or `KEY=VALUE`, or manage a resource with
    /// it, resources with it, and the resources the IaC generator relates to them
    /// directly.
    #[arg(long, value_name = "KEY[=VALUE]")]
    tag: Option<String>,
    /// Workloads whose first resources have the same value of this tag form one
    /// workload, such as `awsApplication` or `app`; without it, workloads follow the
    /// references between resources alone.
    #[arg(long, value_name = "KEY")]
    group_by: Option<String>,
    /// The Region to move to, for the scan of the written templates.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// Apply the scan's `fix` changes to the written templates before the CDK app is
    /// written from them.
    #[arg(long, conflicts_with = "no_scan")]
    fix: bool,
    /// Write no CDK app.
    #[arg(long)]
    no_cdk: bool,
    /// Do not scan the written templates.
    #[arg(long)]
    no_scan: bool,
    /// Minutes to wait for the resource scan and for each generated template.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=1440))]
    wait: u64,
    /// Per-request timeout in seconds, 1 to 3600.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Do not print the summary or the progress line to stderr.
    #[arg(long, short)]
    quiet: bool,
}

const DISCOVER_HELP: &str = "\
discover is in preview: review the templates before you deploy them.

discover reads the account in --from with the credentials given, the account the
workload runs in today. It writes the template of every deployed stack to <DIR>/stacks/.
It then has the CloudFormation IaC generator scan the account (or reuses a scan of the
last day), groups the resources no stack manages into workloads by how they refer to one
another, and writes one template per workload to <DIR>/workloads/ and a CDK app with one
stack per workload to <DIR>/cdk/. Last, it scans the templates for --to. The IaC
generator calls create a resource scan and generated templates in CloudFormation, and
delete the templates again; they change no resource.

Examples:
  preflight-cli discover --from eu-central-1 --profile <profile> --out discovered
  preflight-cli discover --from eu-central-1 --tag app=orders --fix --out orders
  preflight-cli discover --from eu-central-1 --group-by awsApplication --out apps

Exit codes:
  0  templates written
  1  invalid arguments, a directory that is not empty, or a template the scan could
     not read or fix
  3  a call failed or a scan or template did not complete in time
  4  authentication failed";

#[derive(Debug, clap::Args)]
struct PlanArgs {
    /// The input: a template (JSON or YAML), a CDK `cdk.out` directory, `terraform show
    /// -json` output, or a directory: its `cdk.out`, else the one template or plan at its
    /// top level. `-` reads stdin. Default: stdin when it is not a terminal and not
    /// empty, else the current directory.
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
    /// Write the JSON plan here. Without it, the plan goes to stdout when stdout is
    /// redirected or piped.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Indent the JSON plan for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// The Region to move to.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// The Region the workload runs in today, for the partition limits of the move. For a
    /// template that does not say which Region it was written for, a literal of this
    /// Region means the deployment's own Region, so its fix is the deployment Region.
    #[arg(long)]
    from: Option<String>,
    /// Account the input moves to (12 digits), for a move to another account.
    #[arg(long, value_parser = account_id)]
    account: Option<String>,
    /// Save every public response this run fetches to this file, for --data.
    #[arg(long, value_name = "FILE", conflicts_with = "data")]
    data_out: Option<PathBuf>,
    /// Read the public data from a file --data-out wrote, instead of the network.
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,
    /// Per-request timeout in seconds, 1 to 3600.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Do not print the summary or the progress line to stderr.
    #[arg(long, short)]
    quiet: bool,
}

impl PlanArgs {
    /// The scan the plan runs on.
    fn scan(&self) -> ScanArgs {
        ScanArgs {
            paths: self.path.iter().cloned().collect(),
            live: self.live,
            profile: self.profile.clone(),
            role_arn: self.role_arn.clone(),
            out: self.out.clone(),
            all: false,
            fix: false,
            diff: false,
            fix_to: None,
            source: None,
            accept: None,
            format: Format::Json,
            data_out: self.data_out.clone(),
            data: self.data.clone(),
            pretty: self.pretty,
            fail_on: Vec::new(),
            to: self.to.clone(),
            from: self.from.clone(),
            account: self.account.clone(),
            timeout: self.timeout,
            quiet: self.quiet,
        }
    }
}

const MAIN_HELP: &str = "\
Examples:
  preflight-cli scan                                  what breaks in ESC, and why
  preflight-cli scan --from eu-central-1 --diff       the safe fixes, as a diff
  preflight-cli scan . --fail-on blocker              exit 2 if the target lacks something
  preflight-cli compare --from eu-central-1           what eu-central-1 offers and ESC does not

Run `preflight-cli <command> --help` for its options.
Documentation: https://github.com/aws-samples/sample-esc-preflight#documentation";

const PLAN_HELP: &str = "\
The plan runs the scan, then reads the bundled mechanism rules for a move with IaC:
which resources redeploy, which data stores to fill before or after deploying, which
a scan finding blocks, and which need a decision. The plan executes nothing. --out,
--pretty and --quiet are for the plan; the other options apply to the scan it runs.

Examples:
  preflight-cli plan --from eu-central-1
  preflight-cli plan template.yaml --from eu-central-1 --to eusc-de-east-1 --out plan.json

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
    /// AWS profile for the --to Region: its CloudFormation registry replaces the public
    /// data. Implies --live.
    #[arg(long)]
    profile: Option<String>,
    /// Role to assume in the --to Region, on top of the profile or default credentials.
    /// Implies --live.
    #[arg(long)]
    role_arn: Option<String>,
    /// Also read the --to Region's resource schemas from the account to compare
    /// properties. Needs --live, --profile or --role-arn; takes several minutes.
    #[arg(long)]
    properties: bool,
    /// Write the JSON report here. Without it, the report goes to stdout when stdout is
    /// redirected or piped.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Save every public response this run fetches to this file, for --data.
    #[arg(long, value_name = "FILE", conflicts_with = "data")]
    data_out: Option<PathBuf>,
    /// Read the public data from a file --data-out wrote, instead of the network. Live
    /// mode still reads the account.
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,
    /// Per-request timeout in seconds, 1 to 3600.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Indent the JSON report for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// Do not print the summary or the progress line to stderr.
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
  preflight-cli compare --from eu-central-1
  preflight-cli compare --from eu-central-1 --to eusc-de-east-1 --profile <profile> --properties --out c.json

Exit codes:
  0  report produced
  1  invalid input or arguments
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// Templates (JSON or YAML), CDK `cdk.out` directories, `terraform show -json`
    /// output, or directories searched for them; `-` reads stdin. Default: stdin when it
    /// is not a terminal and not empty, else the current directory.
    paths: Vec<String>,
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
    /// Edit CloudFormation and AWS SAM template files in place with the `fix` changes,
    /// then report on the edited templates. For a Terraform plan, the `.tf` files of its
    /// configuration are edited instead, and the plan must be made again. Stdin is not
    /// edited.
    #[arg(long)]
    fix: bool,
    /// As --fix, but print the edits as a unified diff to stdout and write nothing; the
    /// JSON report then goes to --out only.
    #[arg(long, conflicts_with = "fix")]
    diff: bool,
    /// As --fix, but write the CloudFormation and AWS SAM template files, edited or as
    /// they are, under this new or empty directory, by their path under the scanned
    /// path, and leave the originals unchanged. For files without version control.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["fix", "diff"])]
    fix_to: Option<PathBuf>,
    /// With --fix, --diff or --fix-to: the directory of the Terraform root module or CDK
    /// app a plan or cloud assembly was made from, when the scan does not find it next
    /// to the plan.
    #[arg(long, value_name = "DIR")]
    source: Option<PathBuf>,
    /// Accept the findings whose ids (`PF-` and 8 lowercase hex digits) this file names:
    /// in Markdown, the ids under a heading that starts with "Accepted"; in a file
    /// without headings, every id. They stay in the report, marked accepted, and do not
    /// count for --fail-on. Disputed findings have no id.
    #[arg(long, value_name = "FILE")]
    accept: Option<PathBuf>,
    /// The report format: JSON (schema 3), or SARIF 2.1.0 for code-scanning tools.
    #[arg(long, value_enum, default_value_t = Format::Json)]
    format: Format,
    /// Save every public response this run fetches to this file, for --data.
    #[arg(long, value_name = "FILE", conflicts_with = "data")]
    data_out: Option<PathBuf>,
    /// Read the public data from a file --data-out wrote, instead of the network. Live
    /// mode still reads the account.
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,
    /// Indent the JSON report for reading; it is compact by default.
    #[arg(long)]
    pretty: bool,
    /// Exit 2 when a finding of one of these kinds exists that is not accepted, for
    /// example `blocker,hazard`.
    #[arg(long, value_enum, value_delimiter = ',')]
    fail_on: Vec<FailOn>,
    /// The Region to move to.
    #[arg(long, default_value = DEFAULT_REGION)]
    to: String,
    /// The Region the workload runs in today. For a template that does not say which
    /// Region it was written for, a literal of this Region means the deployment's own
    /// Region, so its fix is the deployment Region.
    #[arg(long)]
    from: Option<String>,
    /// Account the input moves to (12 digits), for a move to another account. Literals of
    /// other accounts then break.
    #[arg(long, value_parser = account_id)]
    account: Option<String>,
    /// Per-request timeout in seconds, 1 to 3600.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Do not print the summary, the progress line or input errors to stderr.
    #[arg(long, short)]
    quiet: bool,
}

const SCAN_HELP: &str = "\
The summary goes to stderr; the JSON report to --out, or to stdout when stdout is
redirected or piped.

Examples:
  preflight-cli scan
  preflight-cli scan --profile <profile>
  preflight-cli scan template.yaml --out report.json
  preflight-cli scan infra/ --diff
  preflight-cli scan . --fail-on blocker -q --out report.json
  terraform show -json tfplan | preflight-cli scan - --fail-on blocker

Exit codes:
  0  report produced
  1  invalid arguments, nothing scanned, an input that could not be read or fixed,
     or, with --fail-on, an input that still needs producing
  2  a --fail-on finding exists (wins over 1)
  3  a data source failed
  4  live-mode authentication failed";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// A resource type, service, operation, value or property the target does not
    /// offer, a deviation its user guide documents, or a failed account check.
    Blocker,
    /// A hardcoded value, whether it breaks in the target or only ties the code to one
    /// Region, an environment literal or a documented dependency.
    Hazard,
    /// A disputed or cannot-assess finding, or a guide conflict.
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
        Command::Discover(args) => run_discover(args),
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

/// Starts reading from or recording to a data snapshot, for the Regions a run reads.
fn data_start(
    data: Option<&std::path::Path>,
    out: Option<&std::path::Path>,
    regions: &[&str],
) -> Result<()> {
    match (data, out) {
        (Some(d), _) => provider::snapshot::replay(d, regions),
        (None, Some(_)) => {
            provider::snapshot::record();
            Ok(())
        }
        (None, None) => Ok(()),
    }
}

/// Writes the recorded snapshot, once the run has its data, as `--out` writes a report.
fn data_end(out: Option<&std::path::Path>, regions: &[&str]) -> Result<()> {
    let (Some(o), Some(json)) = (out, provider::snapshot::snapshot_json(regions)) else {
        return Ok(());
    };
    replace_file(o, &json)
        .map_err(|e| ScanError::Input(format!("cannot write {}: {e}", o.display())))
}

/// When the public data was fetched: now, or when the snapshot was written.
fn fetch_time() -> String {
    provider::snapshot::fetched_at().unwrap_or_else(report::now_utc)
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
    if let Some(d) = &args.fix_to
        && std::fs::read_dir(d).is_ok_and(|mut e| e.next().is_some())
    {
        return Err(ScanError::Input(format!(
            "{} is not empty; --fix-to writes into a new or empty directory",
            d.display()
        )));
    }
    if args.source.is_some() && !(args.fix || args.diff || args.fix_to.is_some()) {
        return Err(ScanError::Input(
            "--source needs --fix, --diff or --fix-to".into(),
        ));
    }
    data_start(args.data.as_deref(), args.data_out.as_deref(), &[&args.to])?;
    tui::start(&format!("Scanning for {}", args.to), !args.quiet);
    let assessed = assess_inputs(args, &fetch);
    tui::stop();
    let inputs = assessed?;
    data_end(args.data_out.as_deref(), &[&args.to])?;
    let mut scan = output::scan_inputs(
        &inputs,
        output::Run {
            tool_version: env!("CARGO_PKG_VERSION").into(),
            mode: if args.live || args.profile.is_some() || args.role_arn.is_some() {
                output::Mode::Live
            } else {
                output::Mode::Public
            },
            input_kind: None,
            source_region: args.from.clone(),
            target_region: args.to.clone(),
            target_account: args.account.clone(),
            crosses_partition: None,
        },
    );
    if let Some(file) = &args.accept {
        let ids = output::finding_ids(&reader::read_bounded(file, reader::MAX_INPUT_BYTES)?);
        let unknown = output::accept(&mut scan, &ids);
        if !unknown.is_empty() {
            scan.warnings.push(output::InputWarning {
                input: None,
                warning: report::Warning::new(
                    report::WarningCode::AcceptedNotFound,
                    format!(
                        "{} names finding ids this scan does not have; the gaps may be fixed, so the entries can go",
                        file.display()
                    ),
                    unknown,
                ),
            });
        }
    }
    let report_text = match args.format {
        Format::Json => output::to_json(&scan, args.pretty),
        Format::Sarif => output::to_json(&crate::sarif::sarif(&scan), args.pretty),
    };
    // With --diff, stdout carries the diff and the report goes to --out only.
    let json = if args.diff {
        print!(
            "{}",
            inputs
                .iter()
                .filter_map(|i| i.fixed.as_ref())
                .map(|f| f.diff.as_str())
                .collect::<String>()
        );
        match &args.out {
            Some(_) => write_json(args.out.as_deref(), &report_text)?,
            None => tui::Destination::Nowhere,
        }
    } else {
        write_json(args.out.as_deref(), &report_text)?
    };
    if !args.quiet {
        let run = tui::Run {
            elapsed: Some(started.elapsed()),
            json,
        };
        let st = tui::Style::for_stderr();
        // One scanned input keeps the detailed summary; several get one line each.
        let text = match inputs.as_slice() {
            [
                output::InputScan {
                    scanned: output::Scanned::Report { report, .. },
                    ..
                },
            ] => report::text_summary(report, st, &run),
            _ => crate::summary::inputs_summary(&scan, st, &run),
        };
        eprint!("{text}");
        if args.fix || args.diff || args.fix_to.is_some() {
            eprint!(
                "{}",
                crate::summary::fix_line(&scan, args.fix, args.fix_to.as_deref())
            );
        }
        if let Some(from) = inputs
            .iter()
            .filter_map(|i| i.fixed.as_ref()?.diff_from.as_ref())
            .next()
        {
            eprintln!("Apply the diff with `git apply` from {from}.");
        }
        if args.accept.is_some() {
            eprint!("{}", crate::summary::accept_line(&scan));
        }
    }
    // An input that could not be read or fixed, or nothing scanned at all, fails the
    // run; for a gate, so does an input that still needs producing.
    let failed = inputs.iter().any(|i| {
        matches!(i.scanned, output::Scanned::Error { .. })
            || i.fixed.as_ref().is_some_and(|f| f.failed)
            || (!args.fail_on.is_empty() && matches!(i.scanned, output::Scanned::NeedsInput { .. }))
    }) || !inputs
        .iter()
        .any(|i| matches!(i.scanned, output::Scanned::Report { .. }));
    Ok(match () {
        _ if args.fail_on.iter().any(|f| fails(scan.outcome, *f)) => 2,
        _ if failed => 1,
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

/// How `write_file` put the text in the file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Written {
    /// Through a new file in the directory, renamed over the file, or to a stream.
    Replaced,
    /// Over the file itself, which is not atomic: a reader or a crash can see part of it.
    InPlace,
}

/// Writes `p` through a new file in the same directory, renamed over it. The rename
/// replaces a symlink at `p` instead of writing through it, so a planted link cannot
/// point the report at another file, and readers never see a partial report. An
/// existing file keeps its permissions, and its owner and group where the process may
/// give them to a new file. When the directory takes no new file (a read-only directory,
/// a bind mount), a regular file is written in place, and a warning says so.
pub(crate) fn replace_file(p: &std::path::Path, contents: &str) -> std::io::Result<()> {
    if write_file(p, contents, true)? == Written::InPlace {
        eprintln!(
            "warning: {} was written in place, not through a new file, because its directory takes no new file; a reader or a crash can see part of it",
            printable(&p.display().to_string())
        );
    }
    Ok(())
}

/// `replace_file` that never writes in place: for a set of files that is written as a
/// whole or not at all, where a truncate-and-write would break that.
pub(crate) fn replace_atomic(p: &std::path::Path, contents: &str) -> std::io::Result<()> {
    write_file(p, contents, false).map(|_| ())
}

fn write_file(p: &std::path::Path, contents: &str, in_place_ok: bool) -> std::io::Result<Written> {
    // This process's own stdout or stderr (`--out /dev/stdout > file`) is written
    // through its handle: reopening the path would truncate a file opened with `>>`.
    // So `--out f >> f` appends, as the redirection asks.
    // A terminal, pipe or `/dev/null` is written to as before. A rename would replace
    // the link or device with a regular file.
    if let Ok(m) = std::fs::metadata(p) {
        if let Some(s) = std_stream(&m) {
            return s.write(contents).map(|()| Written::Replaced);
        }
        if is_stream(&m) {
            return std::fs::write(p, contents).map(|()| Written::Replaced);
        }
    }
    // An existing regular file that is not a link may still be rewritten in place when
    // its directory takes no new file.
    let plain = std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    match replace_via_rename(p, contents) {
        Ok(()) => Ok(Written::Replaced),
        Err(_) if plain && in_place_ok => std::fs::write(p, contents).map(|()| Written::InPlace),
        Err(e) => Err(e),
    }
}

/// Gives `new` the owner and group of the file it replaces, as far as the process may:
/// the owner only as root, else the group when the process is in it. What it may not
/// give stays the process's own.
#[cfg(unix)]
fn keep_owner(new: &std::path::Path, old: &std::fs::Metadata) {
    use std::os::unix::fs::{MetadataExt, chown};
    if chown(new, Some(old.uid()), Some(old.gid())).is_err() {
        let _ = chown(new, None, Some(old.gid()));
    }
}

#[cfg(not(unix))]
fn keep_owner(_: &std::path::Path, _: &std::fs::Metadata) {}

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
    let written =
        file.write_all(contents.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| match &existing {
                Some(m) => std::fs::set_permissions(&tmp, m.permissions())
                    .inspect(|()| keep_owner(&tmp, m)),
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
    let path = args.paths.first().map(String::as_str);
    tui::phase(format!("reading {}", input_label(path)));
    let (template, label) = read_input(path, &args.to)?;
    let fetched = fetch(args, &template)?;
    let (report, facts) = evaluate(
        args,
        &template,
        &fetched,
        fetched.depth.clone(),
        &label,
        None,
    );
    Ok((report, template, facts))
}

/// The network half of the scan.
/// Separates the input index from a resource id in the template a multi-input fetch
/// reads, so equal ids of two inputs stay apart.
const SEP: char = '\u{1f}';

/// Every input under the scan's paths, fetched for once and assessed each.
fn assess_inputs(args: &ScanArgs, fetch: Fetch<'_>) -> Result<Vec<output::InputScan>> {
    use crate::discover::Status;
    // Stdin that is not a terminal but empty, as in most CI jobs, means the current
    // directory, as for `plan`.
    let mut piped = None;
    let paths = match args.paths.as_slice() {
        [] if !std::io::stdin().is_terminal() => {
            let text = reader::read_stdin()?;
            if text.trim().is_empty() {
                vec![".".to_string()]
            } else {
                piped = Some(text);
                vec!["-".to_string()]
            }
        }
        [] => vec![".".to_string()],
        p => p.to_vec(),
    };
    // Where a Terraform module outside its configuration directory may be edited.
    let reach: Vec<PathBuf> = paths
        .iter()
        .filter(|p| *p != "-")
        .map(PathBuf::from)
        .chain(args.source.clone())
        .collect();
    tui::phase(format!("finding inputs in {}", paths.join(", ")));
    let found = crate::discover::discover_with(&paths, &args.to, piped);
    if found.is_empty() {
        return Err(ScanError::Input(format!(
            "no CloudFormation template, CDK cloud assembly or Terraform plan in {}",
            paths.join(", ")
        )));
    }
    let read: Vec<(usize, &Template)> = found
        .iter()
        .enumerate()
        .filter_map(|(i, f)| match &f.status {
            Status::Read(t) => Some((i, t.as_ref())),
            _ => None,
        })
        .collect();
    let one = read.len() == 1;
    let fetched = match read.as_slice() {
        [] => None,
        [(_, t)] => Some(fetch(args, t)?),
        _ => Some(fetch(args, &merged(&read))?),
    };
    let mut out = Vec::new();
    let ids = output::id_paths(found.iter().map(|f| f.path.as_str()), &paths);
    let fixing = args.fix || args.diff || args.fix_to.is_some();
    // The source of each plan that is fixed there.
    let sources: Vec<Option<std::result::Result<crate::fix::source::Source, String>>> = found
        .iter()
        .enumerate()
        .map(|(i, f)| {
            use crate::model::InputKind;
            if !(fixing && matches!(f.status, Status::Read(_))) {
                return None;
            }
            match f.kind {
                Some(InputKind::TerraformPlan) => Some(crate::fix::source::terraform_dir(
                    &found,
                    i,
                    &ids,
                    args.source.as_deref(),
                    &args.to,
                )),
                Some(InputKind::CdkAssembly) => Some(crate::fix::source::cdk_dir(
                    &found,
                    i,
                    args.source.as_deref(),
                    &args.to,
                )),
                _ => None,
            }
        })
        .collect();
    for (i, f) in found.into_iter().enumerate() {
        let mut fixed = None;
        let scanned = match f.status {
            Status::Read(t) => {
                let fetched = fetched.as_ref().expect("read inputs were fetched for");
                let depth = if one {
                    fetched.depth.clone()
                } else {
                    let prefix = format!("{i}{SEP}");
                    fetched
                        .depth
                        .iter()
                        .filter_map(|(k, v)| {
                            Some((k.strip_prefix(&prefix)?.to_string(), v.clone()))
                        })
                        .collect()
                };
                tui::phase(format!("assessing {}", f.path));
                let part = (!one).then_some(i);
                let (mut report, _) = evaluate(args, &t, fetched, depth.clone(), &f.path, part);
                let mut template = t;
                let id_path = ids[i].clone();
                // The ids, files and lines of the places as the report before the fix
                // names them, so the places a fix resolves can be named.
                let index = fixing.then(|| {
                    let mut r = report.clone();
                    if !args.all {
                        report::gaps_only(&mut r);
                    }
                    output::place_index(&r, &template, &id_path)
                });
                if fixing && f.path == "-" {
                    fixed = Some(output::Fixed::none(
                        "standard input is not a file to edit; scan the file instead".into(),
                        false,
                    ));
                } else if let Some(source) = &sources[i] {
                    fixed = Some(fix_source(
                        args, &f.path, f.kind, source, &report, &template, &reach,
                    ));
                } else if fixing
                    && matches!(
                        f.kind,
                        Some(
                            crate::model::InputKind::Cloudformation | crate::model::InputKind::Sam
                        )
                    )
                {
                    let dest = args.fix_to.as_ref().map(|d| d.join(&id_path));
                    // A template that cannot be read or written is reported, and the
                    // others are still fixed.
                    match fix_input(
                        args,
                        part,
                        &f.path,
                        dest.as_deref(),
                        &template,
                        &report,
                        fetched,
                        depth,
                    ) {
                        Ok((done, after)) => {
                            if let Some((t, r)) = after {
                                template = Box::new(t);
                                report = r;
                            }
                            fixed = Some(done);
                        }
                        Err(e) => fixed = Some(output::Fixed::none(fix_failure(&e), true)),
                    }
                }
                if let (Some(f), Some(index)) = (fixed.as_mut(), &index) {
                    f.name_places(index);
                }
                // The summary, which the exit code and stderr read, covers every finding.
                if !args.all {
                    report::gaps_only(&mut report);
                }
                output::Scanned::Report {
                    report: Box::new(report),
                    template,
                }
            }
            Status::NeedsInput { command } => output::Scanned::NeedsInput { command },
            Status::Error(message) => output::Scanned::Error { message },
        };
        out.push(output::InputScan {
            id_path: ids[i].clone(),
            path: f.path,
            kind: f.kind,
            scanned,
            fixed,
        });
    }
    if args.diff {
        let mut fixes: Vec<&mut output::Fixed> =
            out.iter_mut().filter_map(|i| i.fixed.as_mut()).collect();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        crate::fix::settle(&mut fixes, &cwd);
    }
    Ok(out)
}

/// `--fix`, `--diff` or `--fix-to` on a plan: the edits in the source of its input. The
/// report stays that of the plan as scanned, which the edits do not change.
fn fix_source(
    args: &ScanArgs,
    path: &str,
    kind: Option<crate::model::InputKind>,
    source: &std::result::Result<crate::fix::source::Source, String>,
    report: &Report,
    template: &Template,
    reach: &[PathBuf],
) -> output::Fixed {
    use crate::fix::source::{Delivery, Kind};
    let source = match source {
        Ok(s) => s,
        Err(reason) => {
            let fixable = report
                .required_changes
                .iter()
                .any(|c| c.tier == remediation::Tier::Fix);
            return if fixable {
                output::Fixed::none(reason.clone(), false)
            } else {
                output::Fixed::default()
            };
        }
    };
    let delivery = match (&args.fix_to, args.diff) {
        (Some(d), _) => Delivery::Copy(d),
        (None, true) => Delivery::Diff,
        (None, false) => Delivery::InPlace,
    };
    let leaf = |id: &str, at: &str| {
        // An output's value is its properties, at `Value...`.
        let r = template
            .resources
            .get(id)
            .or_else(|| template.outputs.get(id))?;
        crate::fix::cdk::string_at(&r.properties, at)
    };
    let kind = match kind {
        Some(crate::model::InputKind::CdkAssembly) => Kind::Cdk(&leaf),
        _ => Kind::Terraform(path, reach),
    };
    crate::fix::source::fix(kind, source, &report.required_changes, delivery)
        .unwrap_or_else(|e| output::Fixed::none(fix_failure(&e), true))
}

/// The reason an input could not be fixed: the text of the failure, without the
/// `invalid input:` of the error that carries it.
fn fix_failure(e: &ScanError) -> String {
    match e {
        ScanError::Input(m) => m.clone(),
        other => other.to_string(),
    }
}

/// `--fix` or `--diff` on one template: what was edited and, when anything was, the
/// edited template and its report. The edits add no resource type, property or service,
/// so the data fetched for the input answers for the edited version as well.
#[allow(clippy::too_many_arguments)]
fn fix_input(
    args: &ScanArgs,
    part: Option<usize>,
    path: &str,
    dest: Option<&std::path::Path>,
    template: &Template,
    report: &Report,
    fetched: &Fetched,
    depth: BTreeMap<String, Vec<depth::DepthCheck>>,
) -> Result<(output::Fixed, Option<(Template, Report)>)> {
    let file = std::path::Path::new(path);
    // With --fix-to every template gets its copy, also one without an edit.
    let copy = |text: Option<&str>| -> Result<Option<String>> {
        let Some(d) = dest else { return Ok(None) };
        let text = match text {
            Some(t) => t.to_string(),
            None => reader::read_bounded(file, reader::MAX_INPUT_BYTES)?,
        };
        if let Some(parent) = d.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ScanError::Input(format!("cannot create {}: {e}", parent.display()))
            })?;
        }
        std::fs::write(d, text)
            .map_err(|e| ScanError::Input(format!("cannot write {}: {e}", d.display())))?;
        Ok(Some(d.display().to_string()))
    };
    let not_fixed = |reason: String| output::Fixed {
        not_fixed: vec![output::NotFixed {
            logical_id: "*".into(),
            path: None,
            find: None,
            reason,
            owner_decides: false,
        }],
        ..output::Fixed::default()
    };
    if !report
        .required_changes
        .iter()
        .any(|c| c.tier == remediation::Tier::Fix)
    {
        let written = copy(None)?;
        return Ok((
            output::Fixed {
                written,
                ..output::Fixed::default()
            },
            None,
        ));
    }
    if !template.macros.is_empty() {
        let written = copy(None)?;
        return Ok((
            output::Fixed {
                written,
                ..not_fixed(format!(
                    "the template uses the macro {}, which changes it at deployment, so an edit cannot be checked against what it produces",
                    template.macros.join(", ")
                ))
            },
            None,
        ));
    }
    if args.fix && std::fs::symlink_metadata(file).is_ok_and(|m| m.file_type().is_symlink()) {
        return Ok((
            not_fixed("the path is a link; fix the file it points to".into()),
            None,
        ));
    }
    let text = reader::read_bounded(file, reader::MAX_INPUT_BYTES)?;
    let done = crate::fix::apply(&text, &report.required_changes)?;
    let mut out = output::Fixed {
        applied: done.applied.len(),
        places: done
            .applied
            .iter()
            .map(|a| output::FixedPlace {
                id: None,
                logical_id: a.logical_id.clone(),
                path: a.path.clone(),
                find: (!a.before.is_empty()).then(|| a.before.clone()),
                edits: Vec::new(),
            })
            .collect(),
        not_fixed: done
            .skipped
            .iter()
            .map(|s| output::NotFixed {
                logical_id: s.logical_id.clone(),
                path: Some(s.path.clone()),
                find: (!s.find.is_empty()).then(|| s.find.clone()),
                reason: s.reason.clone(),
                owner_decides: s.flag,
            })
            .collect(),
        ..output::Fixed::default()
    };
    if done.applied.is_empty() {
        out.written = copy(Some(&text))?;
        return Ok((out, None));
    }
    // A copy is read as itself, so the report's file and line point into it.
    let at = dest.unwrap_or(file);
    let edited = reader::parse_file(at, &done.text).map_err(|e| {
        ScanError::Input(format!(
            "{path}: the edited template does not parse, so nothing was written ({e})"
        ))
    })?;
    if args.fix {
        replace_file(file, &done.text)
            .map_err(|e| ScanError::Input(format!("cannot write {path}: {e}")))?;
    } else if dest.is_some() {
        out.written = copy(Some(&done.text))?;
    } else {
        out.edits_in.insert(PathBuf::from(path), done.applied.len());
        out.files.push(crate::fix::FileChange {
            path: PathBuf::from(path),
            old: Some(text.clone()),
            new: done.text.clone(),
        });
    }
    let shown = at.display().to_string();
    let (after, _) = evaluate(args, &edited, fetched, depth, &shown, part);
    Ok((out, Some((edited, after))))
}

/// The inputs as one template for the fetch: every resource under `<index><SEP><id>`.
/// Only what the fetch reads is merged; each input is assessed on its own.
fn merged(inputs: &[(usize, &Template)]) -> Template {
    let mut m = Template::default();
    for (i, t) in inputs {
        let key = |id: &str| format!("{i}{SEP}{id}");
        for (id, r) in &t.resources {
            let mut r = r.clone();
            r.logical_id = key(id);
            m.resources.insert(key(id), r);
        }
        for (id, v) in &t.configured {
            m.configured.insert(key(id), v.clone());
        }
        m.existing.extend(t.existing.iter().map(|id| key(id)));
        for (id, v) in &t.before {
            m.before.insert(key(id), v.clone());
        }
        for (k, v) in &t.ssm_defaults {
            m.ssm_defaults.insert(key(k), v.clone());
        }
        m.constants.extend(t.constants.iter().cloned());
        if t.format == SourceFormat::TerraformPlan {
            m.format = SourceFormat::TerraformPlan;
        }
    }
    m
}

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
    let fetched_at = fetch_time();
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
    mut depth: BTreeMap<String, Vec<depth::DepthCheck>>,
    input: &str,
    // For one of several inputs: its index in the fetch's merged template.
    part: Option<usize>,
) -> (Report, extractor::PartitionFacts) {
    let region = &args.to;
    let data = &fetched.data;
    let mut facts = data.partition.clone();
    facts.source_partition = extractor::source_partition(template, &facts);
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
    // The account checks of the merged fetch, with the SSM parameters this input uses.
    let account = fetched.account.clone().map(|mut a| {
        if let Some(i) = part {
            let prefix = format!("{i}{SEP}");
            a.ssm_parameters.retain_mut(|p| {
                p.used_by = p
                    .used_by
                    .iter()
                    .filter_map(|u| u.strip_prefix(&prefix).map(String::from))
                    .collect();
                !p.used_by.is_empty()
            });
        }
        a
    });
    let scan = extractor::hazards(template, &facts);
    let provenance = Provenance {
        tool_version: env!("CARGO_PKG_VERSION").into(),
        input: input.to_string(),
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
            account: account.as_ref(),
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
        &crate::account::needs(template, &p.account_id, &args.to),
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

/// The input named, piped stdin, or the current directory, and its label.
fn read_input(path: Option<&str>, region: &str) -> Result<(Template, String)> {
    match path {
        Some(p) => Ok((reader::read(p, region)?, p.to_string())),
        None if !std::io::stdin().is_terminal() => {
            let text = reader::read_stdin()?;
            if text.trim().is_empty() {
                Ok((reader::read(".", region)?, ".".into()))
            } else {
                Ok((reader::parse_text(&text)?, "stdin".into()))
            }
        }
        None => Ok((reader::read(".", region)?, ".".into())),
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

fn run_plan(plan_args: &PlanArgs) -> Result<i32> {
    let scan = plan_args.scan();
    check_regions(scan.from.as_deref(), &scan.to)?;
    data_start(scan.data.as_deref(), scan.data_out.as_deref(), &[&scan.to])?;
    let started = Instant::now();
    tui::start(&format!("Planning the move to {}", scan.to), !scan.quiet);
    let assessed = assess(&scan).map(|(report, template, facts)| {
        tui::phase("ordering the resources into waves");
        let p = crate::plan::build(&report, &template, &facts, scan.from.as_deref());
        (p, report)
    });
    tui::stop();
    let (p, report) = assessed?;
    data_end(scan.data_out.as_deref(), &[&scan.to])?;
    let json = write_json(
        scan.out.as_deref(),
        &output::to_json(&output::plan(&p, &report), scan.pretty),
    )?;
    if !scan.quiet {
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

fn run_discover(args: &DiscoverArgs) -> Result<i32> {
    let facts = partition::facts(&args.from)?;
    if !args.no_scan {
        check_regions(Some(&args.from), &args.to)?;
    }
    let tag = args.tag.as_deref().map(|t| match t.split_once('=') {
        Some((k, v)) => (k.to_string(), Some(v.to_string())),
        None => (t.to_string(), None),
    });
    if tag.as_ref().is_some_and(|(k, _)| k.is_empty()) {
        return Err(ScanError::Input("--tag needs a key".into()));
    }
    let started = Instant::now();
    tui::start(
        &format!("Discovering the IaC of {}", args.from),
        !args.quiet,
    );
    // `discovery.json` records a failed run only in a directory this run starts empty.
    let fresh = std::fs::read_dir(&args.out).map_or(true, |mut e| e.next().is_none());
    let mut partial: Option<crate::account_iac::Discovery> = None;
    let result = (|| -> Result<()> {
        let caller = aws_call::Caller::new(
            &args.from,
            &facts.target_dns_suffix,
            args.profile.as_deref(),
            args.role_arn.as_deref(),
            Duration::from_secs(args.timeout),
        )?;
        let (account, _) = live::identity(&caller)?;
        let d = partial.insert(crate::account_iac::Discovery::new(&account, &args.from));
        crate::account_iac::run(
            &caller,
            &crate::account_iac::Options {
                out: args.out.clone(),
                tag: tag.clone(),
                group_by: args.group_by.clone(),
                wait: Duration::from_secs(args.wait * 60),
                poll: Duration::from_secs(10),
            },
            d,
        )?;
        tui::phase("checking what the templates leave out");
        d.coverage = Some(crate::coverage::check(
            &caller,
            &args.from,
            tag.as_ref(),
            &d.scanned_ids,
            &d.hosted_zones,
        ));
        Ok(())
    })();
    tui::stop();
    if let Err(e) = result {
        // What was written until the error, next to the files.
        if let Some(mut d) = partial
            && fresh
            && args.out.is_dir()
        {
            d.error = Some(e.to_string());
            let _ = crate::account_iac::save(&d, &args.out);
        }
        return Err(e);
    }
    let mut d = partial.expect("set by a completed run");
    let mut inputs: Vec<String> = Vec::new();
    for dir in ["stacks", "workloads"] {
        if args.out.join(dir).is_dir() {
            inputs.push(args.out.join(dir).display().to_string());
        }
    }
    let data = args.out.join(".preflight-data.json");
    let scan = |fix: bool, quiet: bool, data_out: bool| ScanArgs {
        paths: inputs.clone(),
        live: false,
        profile: None,
        role_arn: None,
        out: Some(args.out.join("preflight-report.json")),
        all: false,
        fix,
        diff: false,
        fix_to: None,
        source: None,
        accept: None,
        format: Format::Json,
        data_out: data_out.then(|| data.clone()),
        data: (!data_out).then(|| data.clone()),
        pretty: false,
        fail_on: Vec::new(),
        to: args.to.clone(),
        from: Some(args.from.clone()),
        account: None,
        timeout: args.timeout,
        quiet,
    };
    let scanning = !args.no_scan && !inputs.is_empty();
    // The saved public data of the first scan serves the second; it goes on every path.
    let written = (|| -> Result<()> {
        if scanning && args.fix {
            run_scan(&scan(true, true, true))?;
        }
        if !args.no_cdk && !d.workloads.is_empty() {
            let templates: Vec<(String, serde_json::Value, Vec<String>)> = d
                .workloads
                .iter()
                .map(|w| {
                    let t = std::fs::read_to_string(args.out.join(&w.file))
                        .map_err(|e| ScanError::Input(format!("{}: {e}", w.file)))
                        .and_then(|s| {
                            serde_json::from_str(&s)
                                .map_err(|e| ScanError::Input(format!("{}: {e}", w.file)))
                        })?;
                    Ok((w.name.clone(), t, w.imports.clone()))
                })
                .collect::<Result<_>>()?;
            let inputs: Vec<crate::cdk_app::Input> = templates
                .iter()
                .map(|(n, t, i)| crate::cdk_app::Input {
                    name: n,
                    template: t,
                    imports: i,
                })
                .collect();
            d.cdk = Some(crate::cdk_app::write(&args.out.join("cdk"), &inputs)?);
        }
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&data);
        d.error = Some(e.to_string());
        let _ = crate::account_iac::save(&d, &args.out);
        return Err(e);
    }
    let code = (|| {
        crate::account_iac::save(&d, &args.out)?;
        if !args.quiet {
            let out = args.out.display().to_string();
            // Without a scan, the scan comes next; after one, the CDK app's synth.
            let next = if !scanning && !inputs.is_empty() {
                Some(format!(
                    "preflight-cli scan {} --from {} --to {}",
                    inputs.join(" "),
                    args.from,
                    args.to
                ))
            } else {
                d.cdk
                    .as_ref()
                    .map(|_| format!("cd {out}/cdk && npm install && npx cdk synth"))
            };
            eprint!(
                "{}",
                crate::summary::discovery_summary(
                    &d,
                    &out,
                    next.as_deref(),
                    tui::Style::for_stderr(),
                    started.elapsed()
                )
            );
        }
        if scanning {
            run_scan(&scan(false, args.quiet, !args.fix))
        } else {
            Ok(0)
        }
    })();
    let _ = std::fs::remove_file(&data);
    code
}

fn run_compare(args: &CompareArgs) -> Result<i32> {
    let regions = [args.from.as_str(), args.to.as_str()];
    data_start(args.data.as_deref(), args.data_out.as_deref(), &regions)?;
    let started = Instant::now();
    tui::start(
        &format!("Comparing {} with {}", args.from, args.to),
        !args.quiet,
    );
    let compared = compare(args);
    tui::stop();
    let c = compared?;
    data_end(args.data_out.as_deref(), &regions)?;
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
    let fetched_at = fetch_time();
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

    /// The live quota checks read the merged inputs, so what the state keeps carries over.
    #[test]
    fn merged_inputs_keep_what_the_state_holds() {
        let t = crate::reader::parse_text(include_str!("../tests/fixtures/tf-update-plan.json"))
            .unwrap();
        let m = merged(&[(0, &t), (1, &t)]);
        assert_eq!(m.existing.len(), 2 * t.existing.len());
        assert_eq!(m.before.len(), 2 * t.before.len());
        assert!(!t.before.is_empty());
        let key = format!("1{SEP}aws_vpc.this");
        assert!(m.existing.contains(&key) && m.before.contains_key(&key));
        // Kept in the target, the VPCs need no quota from the merged inputs either.
        let vpcs = |t: &Template| {
            crate::account::needs(t, "111122223333", "eu-west-1")
                .quotas
                .iter()
                .any(|(r, _, _)| r.id == "quota-vpcs-per-region")
        };
        assert!(!vpcs(&t) && !vpcs(&m));
        assert!(
            crate::account::needs(&m, "444455556666", "eu-west-1")
                .quotas
                .iter()
                .any(|(r, n, _)| r.id == "quota-vpcs-per-region" && *n == 2)
        );
    }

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
        let Command::Scan(a) = Cli::try_parse_from(["preflight-cli", "scan", path])
            .unwrap()
            .command
        else {
            panic!("scan");
        };
        a
    }

    #[test]
    fn a_scan_fetches_once() {
        let dir = std::env::temp_dir().join(format!("preflight-cli-fetch-{}", std::process::id()));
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

    #[cfg(unix)]
    #[test]
    fn a_file_in_a_directory_that_takes_no_new_file_is_written_in_place_only_when_allowed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("in-place");
        let file = dir.0.join("f.txt");
        std::fs::write(&file, "old").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(&file).unwrap();
        // A new file in the directory: replaced, with the mode and owner of the old one.
        assert_eq!(write_file(&file, "one", false).unwrap(), Written::Replaced);
        let after = std::fs::metadata(&file).unwrap();
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(after.permissions().mode() & 0o777, 0o640);
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        }
        // A directory that takes no new file.
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o555)).unwrap();
        let root = std::fs::write(dir.0.join("probe"), "").is_ok();
        if root {
            eprintln!("skipped: the process ignores directory modes (root)");
        } else {
            assert!(write_file(&file, "two", false).is_err());
            assert!(replace_atomic(&file, "two").is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "one");
            assert_eq!(write_file(&file, "two", true).unwrap(), Written::InPlace);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        }
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).unwrap();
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
        let Command::Scan(a) =
            Cli::try_parse_from(["preflight-cli", "scan", "--fail-on", "blocker,hazard"])
                .unwrap()
                .command
        else {
            panic!("scan");
        };
        assert_eq!(a.fail_on, [FailOn::Blocker, FailOn::Hazard]);
    }

    #[test]
    fn compare_rejects_one_region_before_any_request() {
        let Command::Compare(c) = Cli::try_parse_from([
            "preflight-cli",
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
            "preflight-cli",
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

    /// Rejected when the arguments are parsed or the Regions checked, before any input
    /// is read or any host contacted.
    #[test]
    fn plan_rejects_scan_only_options_a_second_input_and_a_same_region_move() {
        // Scan-only options are not plan options, so plan's help does not list them.
        for args in [
            &["preflight-cli", "plan", "--fail-on", "blocker"][..],
            &["preflight-cli", "plan", "--all"],
            &["preflight-cli", "plan", "--fix"],
            &["preflight-cli", "plan", "--diff"],
            &["preflight-cli", "plan", "--fix-to", "out"],
            &["preflight-cli", "plan", "--accept", "gaps.md"],
            &["preflight-cli", "plan", "--format", "json"],
            &["preflight-cli", "plan", "a.yaml", "b.yaml"],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
        let same = [
            "preflight-cli",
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
            check_regions(p.from.as_deref(), &p.to)
                .unwrap_err()
                .to_string()
                .contains("the same Region")
        );
        assert!(Cli::try_parse_from(["preflight-cli", "plan", "--from", "eu-central-1"]).is_ok());
    }

    /// Every option of every command has a row in that command's option tables in the
    /// CLI reference, and every row names an option the command has.
    #[test]
    fn every_option_is_in_the_cli_reference() {
        use clap::CommandFactory;
        let path = format!("{}/docs/reference.md", env!("CARGO_MANIFEST_DIR"));
        let reference = std::fs::read_to_string(&path).unwrap();
        let flag = regex_lite::Regex::new(r"(?:^|[\s`,/])(--?[a-z][a-z0-9-]*)").unwrap();
        // The options the first cell of each table row of a command's section names.
        let documented = |name: &str| -> BTreeSet<String> {
            let start = reference
                .find(&format!("\n## {name}\n"))
                .unwrap_or_else(|| panic!("no section {name} in docs/reference.md"));
            let rest = &reference[start + 1..];
            let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
            rest[..end]
                .lines()
                .filter_map(|l| l.strip_prefix("| `"))
                .flat_map(|l| {
                    let cell = format!("`{}", l.split(" | ").next().unwrap_or(""));
                    flag.captures_iter(&cell)
                        .map(|c| c[1].to_string())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let mut wrong = Vec::new();
        for cmd in Cli::command().get_subcommands() {
            let name = cmd.get_name();
            if name == "help" {
                continue;
            }
            let docs = documented(name);
            let mut has = BTreeSet::new();
            for arg in cmd.get_arguments() {
                let flags = arg
                    .get_long()
                    .map(|l| format!("--{l}"))
                    .into_iter()
                    .chain(arg.get_short().map(|c| format!("-{c}")));
                for f in flags.filter(|f| f != "--help" && f != "-h") {
                    if !docs.contains(&f) {
                        wrong.push(format!("{name} {f}: no row"));
                    }
                    has.insert(f);
                }
            }
            for f in docs.difference(&has) {
                wrong.push(format!("{name} {f}: not an option"));
            }
        }
        assert!(wrong.is_empty(), "docs/reference.md: {wrong:?}");
    }

    #[test]
    fn a_region_without_knowledge_data_needs_live_mode() {
        let e = gate("cn-north-1", false, false).unwrap_err();
        assert_eq!(e.exit_code(), 1);
        assert!(e.to_string().contains("--profile"));
        assert!(gate("cn-north-1", false, true).is_ok());
        assert!(gate("eu-west-1", true, false).is_ok());
    }

    fn scan_with(args: &[&str]) -> ScanArgs {
        let mut argv = vec!["preflight-cli", "scan"];
        argv.extend(args);
        let Command::Scan(a) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("scan");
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
                .join(format!("preflight-cli-{name}-{}-{n}", std::process::id()));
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

    /// `scan --fix` (or the flags in `extra`) on a copy of a fixture, offline: the
    /// scanned input, the text of the copy afterwards and its first text.
    fn fixed(fixture_name: &str, extra: &[&str]) -> (output::InputScan, String, String) {
        let dir = Scratch::new(&format!("fix-{}", fixture_name.replace(['.', '/'], "-")));
        let copy = dir.file("template.yaml");
        let before = std::fs::read_to_string(fixture(fixture_name)).unwrap();
        std::fs::write(&copy, &before).unwrap();
        let mut argv = vec![copy.as_str(), "--quiet"];
        if !extra.contains(&"--diff") {
            argv.push("--fix");
        }
        argv.extend(extra);
        let mut inputs = assess_inputs(&scan_with(&argv), &|_, t| Ok(offline(t))).unwrap();
        let text = std::fs::read_to_string(&copy).unwrap();
        (inputs.remove(0), text, before)
    }

    fn report_of(i: &output::InputScan) -> &Report {
        match &i.scanned {
            output::Scanned::Report { report, .. } => report,
            _ => panic!("not scanned"),
        }
    }

    fn fixes_left(r: &Report) -> Vec<&remediation::RequiredChange> {
        r.required_changes
            .iter()
            .filter(|c| c.tier == remediation::Tier::Fix)
            .collect()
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
    fn a_fix_fetches_as_often_as_a_scan() {
        let fetches = Cell::new(0);
        let count = |_: &ScanArgs, t: &Template| {
            fetches.set(fetches.get() + 1);
            Ok(offline(t))
        };
        let dir = Scratch::new("fix-fetches");
        let copy = dir.file("t.yaml");
        std::fs::copy(fixture("fix-template.yaml"), &copy).unwrap();
        assess_inputs(
            &scan_with(&[&copy, "--fix", "--from", "eu-central-1"]),
            &count,
        )
        .unwrap();
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn fix_edits_in_place_matches_its_golden_file_and_leaves_no_fix() {
        let (i, text, _) = fixed("fix-template.yaml", &["--from", "eu-central-1"]);
        golden("fix.golden.yaml", &text);
        assert!(text.contains("# A service written for eu-central-1."));
        assert!(text.contains("# basic logging"));
        let f = i.fixed.as_ref().unwrap();
        assert!(f.applied > 0 && f.not_fixed.is_empty(), "{:?}", f.not_fixed);
        assert!(f.diff.is_empty(), "--fix writes, it prints no diff");
        let r = report_of(&i);
        assert!(fixes_left(r).is_empty(), "{:?}", r.required_changes);
        // The report is of the edited file: a scan of it agrees.
        let dir = Scratch::new("fix-rescan");
        let copy = dir.file("template.yaml");
        std::fs::write(&copy, &text).unwrap();
        let mut scan = scan_args(&copy);
        scan.from = Some("eu-central-1".into());
        let (plain, ..) = assess_with(&scan, &|_, t| Ok(offline(t))).unwrap();
        assert_eq!(
            serde_json::to_string(&plain.required_changes).unwrap(),
            serde_json::to_string(&r.required_changes).unwrap()
        );
    }

    #[test]
    fn diff_prints_the_edits_and_writes_nothing() {
        let (i, text, before) = fixed("fix-template.yaml", &["--diff", "--from", "eu-central-1"]);
        assert_eq!(text, before, "--diff leaves the file as it was");
        let f = i.fixed.as_ref().unwrap();
        assert!(
            f.diff
                .starts_with("--- a/template.yaml\n+++ b/template.yaml\n")
                && f.diff.contains("\n@@ -"),
            "{}",
            f.diff
        );
        let removed = f
            .diff
            .lines()
            .filter(|l| l.starts_with('-') && !l.starts_with("---"));
        assert_eq!(
            removed.count(),
            f.diff
                .lines()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .count()
        );
        // The diff applied to the file gives what --fix writes.
        let (_, written, _) = fixed("fix-template.yaml", &["--from", "eu-central-1"]);
        let mut lines: Vec<String> = Vec::new();
        let old: Vec<&str> = before.split_inclusive('\n').collect();
        let mut at = 0;
        for l in f.diff.lines().skip(2) {
            if let Some(h) = l.strip_prefix("@@ -") {
                let start = h.split(',').next().unwrap().parse::<usize>().unwrap() - 1;
                lines.extend(old[at..start].iter().map(|s| s.to_string()));
                at = start;
            } else if let Some(new) = l.strip_prefix('+') {
                lines.push(format!("{new}\n"));
            } else if l.starts_with('-') {
                at += 1;
            } else {
                lines.push(old[at].to_string());
                at += 1;
            }
        }
        lines.extend(old[at..].iter().map(|s| s.to_string()));
        assert_eq!(lines.concat(), written);
        assert!(
            fixes_left(report_of(&i)).is_empty(),
            "the report is of the edited text"
        );
    }

    #[test]
    fn from_makes_the_source_region_a_fix_without_another_option() {
        let (without, text, _) = fixed("fix-template.yaml", &[]);
        assert!(text.contains("DEPLOY_REGION: eu-central-1"), "{text}");
        let (with, text, _) = fixed("fix-template.yaml", &["--from", "eu-central-1"]);
        assert!(text.contains("DEPLOY_REGION: !Ref AWS::Region"), "{text}");
        assert!(with.fixed.unwrap().applied > without.fixed.unwrap().applied);
    }

    #[test]
    fn edits_that_cannot_be_made_are_reported_and_stay_fixes() {
        let (i, _, _) = fixed("fix-skips-template.yaml", &["--from", "eu-central-1"]);
        let f = i.fixed.as_ref().unwrap();
        assert!(f.applied > 0);
        assert!(
            f.not_fixed
                .iter()
                .any(|n| n.reason.contains("block scalar")),
            "{:?}",
            f.not_fixed
        );
        assert!(!fixes_left(report_of(&i)).is_empty());
    }

    #[test]
    fn fix_leaves_a_link_and_the_file_it_points_to() {
        let dir = Scratch::new("fix-link");
        let (real, link) = (dir.file("real.yaml"), dir.file("link.yaml"));
        std::fs::copy(fixture("fix-template.yaml"), &real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let inputs = assess_inputs(
            &scan_with(&[&link, "--fix", "--from", "eu-central-1"]),
            &|_, t| Ok(offline(t)),
        )
        .unwrap();
        let f = inputs[0].fixed.as_ref().unwrap();
        assert_eq!(f.applied, 0);
        assert!(f.not_fixed[0].reason.contains("link"), "{:?}", f.not_fixed);
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            std::fs::read_to_string(fixture("fix-template.yaml")).unwrap()
        );
    }

    #[test]
    fn fix_keeps_the_indentation_the_parser_needed_help_with() {
        let src = "Resources:\n  R:\n    Type: AWS::S3::BucketPolicy\n    Properties:\n      Bucket: b\n      PolicyDocument: {\n      Statement: [\n      ]\n      }\n      Arn: arn:aws:s3:::b\n";
        let changes = {
            let dir = Scratch::new("fix-loose");
            let f = dir.file("t.yaml");
            std::fs::write(&f, src).unwrap();
            let (r, ..) = assess_with(&scan_args(&f), &|_, t| Ok(offline(t))).unwrap();
            r.required_changes
        };
        let done = crate::fix::apply(src, &changes).unwrap();
        assert!(!done.applied.is_empty(), "{:?}", done.skipped);
        assert!(done.text.contains("Arn: !Sub"), "{}", done.text);
        for (a, b) in src.lines().zip(done.text.lines()) {
            let indent = |l: &str| l.len() - l.trim_start().len();
            assert_eq!(indent(a), indent(b), "{}", done.text);
        }
    }

    #[test]
    fn a_single_template_with_cdk_metadata_is_fixed_as_cloudformation() {
        let (i, text, _) = fixed(
            "fix-cdk-metadata-template.yaml",
            &["--from", "eu-central-1"],
        );
        assert_eq!(i.kind, Some(crate::model::InputKind::Cloudformation));
        assert!(i.fixed.as_ref().is_some_and(|f| f.applied > 0));
        assert!(
            text.contains("DEPLOY_REGION: !Ref AWS::Region") && !text.contains("Aws."),
            "{text}"
        );
    }

    #[test]
    fn fix_to_writes_copies_by_their_path_and_leaves_the_originals() {
        let dir = Scratch::new("fix-to");
        let src = std::path::Path::new(&dir.0).join("src");
        std::fs::create_dir_all(src.join("a")).unwrap();
        let (edited, plain) = (src.join("a/t.yaml"), src.join("plain.json"));
        let before = std::fs::read_to_string(fixture("fix-template.yaml")).unwrap();
        std::fs::write(&edited, &before).unwrap();
        let as_is = "{\"Resources\": {\"B\": {\"Type\": \"AWS::S3::Bucket\"}}}";
        std::fs::write(&plain, as_is).unwrap();
        let out = std::path::Path::new(&dir.0).join("out");
        let (s, o) = (src.display().to_string(), out.display().to_string());
        let inputs = assess_inputs(
            &scan_with(&[&s, "--fix-to", &o, "--from", "eu-central-1"]),
            &|_, t| Ok(offline(t)),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&edited).unwrap(), before);
        // The fix text is what --fix writes; a template without an edit is copied as is.
        let (_, fixed_text, _) = fixed("fix-template.yaml", &["--from", "eu-central-1"]);
        assert_eq!(
            std::fs::read_to_string(out.join("a/t.yaml")).unwrap(),
            fixed_text
        );
        assert_eq!(
            std::fs::read_to_string(out.join("plain.json")).unwrap(),
            as_is
        );
        let copy = inputs.iter().find(|i| i.path.ends_with("t.yaml")).unwrap();
        let f = copy.fixed.as_ref().unwrap();
        assert!(f.applied > 0 && f.diff.is_empty());
        assert_eq!(
            f.written.as_deref(),
            Some(out.join("a/t.yaml").to_str().unwrap())
        );
        assert!(
            fixes_left(report_of(copy)).is_empty(),
            "the report is of the copy"
        );
    }

    #[test]
    fn fix_to_needs_a_new_or_empty_directory() {
        let dir = Scratch::new("fix-to-full");
        let out = dir.file("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(std::path::Path::new(&out).join("x"), "").unwrap();
        let args = scan_with(&[&fixture("fix-template.yaml"), "--fix-to", &out, "--quiet"]);
        let e = run_scan(&args).unwrap_err().to_string();
        assert!(e.contains("not empty"), "{e}");
        assert!(Cli::try_parse_from(["preflight-cli", "scan", "--fix", "--fix-to", "o"]).is_err());
    }

    #[test]
    fn a_template_that_cannot_be_written_is_reported_and_the_others_are_fixed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("fix-ro");
        let base = std::path::Path::new(&dir.0);
        for d in ["ro", "rw"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
            std::fs::copy(fixture("fix-template.yaml"), base.join(d).join("t.yaml")).unwrap();
        }
        std::fs::set_permissions(base.join("ro"), std::fs::Permissions::from_mode(0o555)).unwrap();
        let root = base.display().to_string();
        let inputs = assess_inputs(
            &scan_with(&[&root, "--fix", "--from", "eu-central-1"]),
            &|_, t| Ok(offline(t)),
        );
        std::fs::set_permissions(base.join("ro"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let inputs = inputs.unwrap();
        let by = |d: &str| inputs.iter().find(|i| i.path.contains(d)).unwrap();
        // Root can write anywhere; the check is only meaningful as a normal user.
        if by("/ro/").fixed.as_ref().unwrap().failed {
            assert!(by("/rw/").fixed.as_ref().unwrap().applied > 0);
            assert!(!by("/rw/").fixed.as_ref().unwrap().failed);
        }
    }

    #[test]
    fn a_plan_without_a_configuration_next_to_it_is_reported_not_edited() {
        let inputs = assess_inputs(&scan_with(&[&fixture("tf-plan.json"), "--fix"]), &|_, t| {
            Ok(offline(t))
        })
        .unwrap();
        let f = inputs[0].fixed.as_ref().unwrap();
        assert_eq!(f.applied, 0);
        assert!(
            f.not_fixed[0].reason.contains("--source"),
            "{:?}",
            f.not_fixed
        );
    }

    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &to.join(e.file_name()));
            } else {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }

    /// A copy of the Terraform fixture's configuration and its plan, in a directory of
    /// their own: `app` and `plans/root.json`.
    fn tf_copy(name: &str) -> (Scratch, String, String) {
        let dir = Scratch::new(name);
        let base = std::path::Path::new(&dir.0);
        copy_dir(
            std::path::Path::new(&fixture("tf-src/app")),
            &base.join("app"),
        );
        std::fs::create_dir_all(base.join("plans")).unwrap();
        std::fs::copy(
            fixture("tf-src/plans/root.json"),
            base.join("plans/root.json"),
        )
        .unwrap();
        let (app, plan) = (dir.file("app"), dir.file("plans/root.json"));
        (dir, app, plan)
    }

    /// The Terraform fixture with its `net` module moved next to the configuration, so
    /// the module call is `../shared/net`.
    fn tf_outside(name: &str) -> (Scratch, String, String, String) {
        let (dir, app, plan) = tf_copy(name);
        let base = std::path::Path::new(&dir.0);
        std::fs::create_dir_all(base.join("shared")).unwrap();
        std::fs::rename(base.join("app/modules/net"), base.join("shared/net")).unwrap();
        let text = std::fs::read_to_string(&plan).unwrap();
        std::fs::write(&plan, text.replace("./modules/net", "../shared/net")).unwrap();
        let main = base.join("app/main.tf");
        let text = std::fs::read_to_string(&main).unwrap();
        std::fs::write(&main, text.replace("./modules/net", "../shared/net")).unwrap();
        let shared = dir.file("shared");
        (dir, app, plan, shared)
    }

    /// The reason a resource is not fixed, if it is not.
    fn why_not(f: &output::Fixed, id: &str) -> Option<String> {
        f.not_fixed
            .iter()
            .find(|n| n.logical_id == id)
            .map(|n| n.reason.clone())
    }

    #[test]
    fn a_module_outside_the_configuration_is_edited_in_place_when_it_is_scanned() {
        let net = "module.net.aws_s3_bucket_policy.logs";
        let (dir, app, plan, shared) = tf_outside("tf-outside-fix");
        // Not under a scanned path: refused as before, nothing is written.
        let before = read_tree(&shared);
        let inputs = tf_scan(&[&app, &plan, "--diff"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(
            why_not(f, net).as_deref(),
            Some("module is outside the configuration directory")
        );
        assert_eq!(read_tree(&shared), before);
        // Under a scanned path: edited where it is, and the rest as before.
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--fix"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!((f.applied, f.failed), (7, false), "{:?}", f.not_fixed);
        assert_eq!(why_not(f, net), None);
        let after = read_tree(&shared);
        assert!(
            after["net/main.tf"]
                .contains("\"arn:${data.aws_partition.current.partition}:s3:::net-logs\"")
        );
        drop(dir);
    }

    /// The files whose text differs between the directory `base` and the copy of it that
    /// `--fix-to` wrote under `copy`, by their path under both.
    fn changed_in(base: &str, copy: &str) -> BTreeSet<String> {
        let (before, after) = (read_tree(base), read_tree(copy));
        after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The files a diff names, by their path under `base`.
    fn diffed(diff: &str, base: &str) -> BTreeSet<String> {
        diff.lines()
            .filter_map(|l| l.strip_prefix("+++ "))
            .map(|p| {
                let p = p.trim_start_matches("b/");
                p.strip_prefix(&format!("{base}/")).unwrap_or(p).to_string()
            })
            .collect()
    }

    /// What is not fixed and why, without the links a copy leaves out.
    fn reasons(f: &output::Fixed) -> Vec<(String, Option<String>, String, bool)> {
        f.not_fixed
            .iter()
            .filter(|n| n.logical_id != "*")
            .map(|n| {
                (
                    n.logical_id.clone(),
                    n.path.clone(),
                    n.reason.clone(),
                    n.owner_decides,
                )
            })
            .collect()
    }

    #[test]
    fn a_module_outside_the_configuration_is_in_the_diff_and_in_a_copy() {
        let net = "module.net.aws_s3_bucket_policy.logs";
        let (dir, app, plan, shared) = tf_outside("tf-outside-diff");
        let base = dir.0.display().to_string();
        let before = read_tree(&shared);
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--diff"]);
        let d = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(read_tree(&shared), before, "--diff writes nothing");
        assert_eq!(why_not(d, net), None);
        assert_eq!(d.applied, 7);
        assert!(
            d.diff.contains("shared/net/main.tf"),
            "the module is in the diff"
        );
        // A copy holds the module where the original has it, and edits it.
        let out = std::path::Path::new(&dir.0)
            .join("out")
            .display()
            .to_string();
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--fix-to", &out]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(why_not(f, net), None);
        assert_eq!(f.applied, 7);
        assert_eq!(
            f.written.as_deref(),
            Some(format!("{out}/app/app").as_str())
        );
        assert_eq!(reasons(f), reasons(d));
        let copy = read_tree(&format!("{out}/app"));
        assert!(
            copy["shared/net/main.tf"]
                .contains("\"arn:${data.aws_partition.current.partition}:s3:::net-logs\"")
        );
        assert!(!copy.keys().any(|k| k.starts_with("plans/")), "{copy:?}");
        // The diff and the copy change the same files, and the originals stay.
        let mut want = changed_in(&base, &format!("{out}/app"));
        want.retain(|k| !k.starts_with("out/"));
        assert_eq!(want, diffed(&d.diff, &base), "{}", d.diff);
        assert_eq!(read_tree(&shared), before);
        // The module of --diff that no scanned path holds is refused with the reason of
        // a copy that does not hold it, and the same text for every mode.
        let inputs = tf_scan(&[&app, &plan, "--diff"]);
        let d = plan_of(&inputs).fixed.as_ref().unwrap();
        let out2 = std::path::Path::new(&dir.0)
            .join("out2")
            .display()
            .to_string();
        let inputs = tf_scan(&[&app, &plan, "--fix-to", &out2]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(
            why_not(f, net).as_deref(),
            Some("module is outside the configuration directory")
        );
        assert_eq!(reasons(f), reasons(d));
        assert_eq!((f.applied, d.applied), (6, 6));
        assert!(!std::path::Path::new(&out2).join("app/shared").exists());
        assert_eq!(read_tree(&shared), before);
    }

    /// The process working directory set for one test and restored with the value, also on
    /// a panic. A test that changes it starts with `isolated!()`, so it runs alone in a
    /// process of its own and no other test reads the directory while it is changed.
    struct InDir {
        old: PathBuf,
    }

    impl InDir {
        fn new(dir: &std::path::Path) -> Self {
            let old = std::env::current_dir().unwrap();
            std::env::set_current_dir(dir).unwrap();
            Self { old }
        }
    }

    impl Drop for InDir {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.old);
        }
    }

    /// Runs the test it is called from again, alone, in a process of its own, and says
    /// whether this is that process (so the test goes on). In the first process it checks
    /// the result of the second and returns false.
    fn run_isolated(function: &str) -> bool {
        const MARK: &str = "ESC_TEST_ISOLATED";
        if std::env::var_os(MARK).is_some() {
            return true;
        }
        let name = function.trim_end_matches("::probe");
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--test-threads=1", "--nocapture"])
            .env(MARK, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{name} failed alone:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        false
    }

    macro_rules! isolated {
        () => {{
            fn probe() {}
            if !run_isolated(std::any::type_name_of_val(&probe)) {
                return;
            }
        }};
    }

    const OUTSIDE: &str = "module is outside the configuration directory";

    #[test]
    fn a_relative_dot_root_does_not_edit_a_module_outside_the_scanned_paths() {
        isolated!();
        // The same layout as `tf_outside`, scanned from inside the configuration
        // directory: the root is `.`, and a scan without a path is the same scan.
        for (n, mode) in [("fix", "--fix"), ("diff", "--diff")] {
            let (dir, app, plan, shared) = tf_outside(&format!("tf-dot-{n}"));
            let before = (read_tree(&shared), read_tree(&app));
            let net = "module.net.aws_s3_bucket_policy.logs";
            let inputs = {
                let _cwd = InDir::new(std::path::Path::new(&app));
                tf_scan(&[".", "../plans/root.json", mode])
            };
            let f = plan_of(&inputs).fixed.as_ref().unwrap();
            assert_eq!(why_not(f, net).as_deref(), Some(OUTSIDE), "{mode}");
            assert!(!f.diff.contains("shared/net"), "{mode}: {}", f.diff);
            assert_eq!(
                read_tree(&shared),
                before.0,
                "{mode}: nothing outside changes"
            );
            if mode == "--diff" {
                assert_eq!(read_tree(&app), before.1);
            }
            drop(dir);
            assert!(!std::path::Path::new(&plan).exists());
        }
    }

    #[test]
    fn a_scan_without_a_path_does_not_edit_a_module_outside_the_directory() {
        isolated!();
        // A scan without a path reads `.`; the plan sits in the configuration directory.
        let (dir, app, plan, shared) = tf_outside("tf-nopath");
        std::fs::copy(&plan, std::path::Path::new(&app).join("root.json")).unwrap();
        let before = read_tree(&shared);
        let inputs = {
            let _cwd = InDir::new(std::path::Path::new(&app));
            tf_scan(&[".", "--fix"])
        };
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(
            why_not(f, "module.net.aws_s3_bucket_policy.logs").as_deref(),
            Some(OUTSIDE)
        );
        assert_eq!(read_tree(&shared), before);
        drop(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_module_directory_that_is_a_link_to_outside_the_scanned_paths_is_not_edited() {
        let (dir, app, plan) = tf_copy("tf-dirlink");
        let base = std::path::Path::new(&dir.0);
        std::fs::create_dir_all(base.join("ext")).unwrap();
        std::fs::rename(base.join("app/modules/net"), base.join("ext/net")).unwrap();
        std::os::unix::fs::symlink("../../ext/net", base.join("app/modules/net")).unwrap();
        let ext = dir.file("ext");
        let before = read_tree(&ext);
        for mode in ["--diff", "--fix"] {
            let inputs = tf_scan(&[&app, &plan, mode]);
            let f = plan_of(&inputs).fixed.as_ref().unwrap();
            assert_eq!(
                why_not(f, "module.net.aws_s3_bucket_policy.logs").as_deref(),
                Some(OUTSIDE),
                "{mode}"
            );
            assert_eq!(
                read_tree(&ext),
                before,
                "{mode}: the link target is not edited"
            );
        }
        // Scanned, the target is edited where it is.
        let inputs = tf_scan(&[&app, &plan, &ext, "--source", &app, "--diff"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(why_not(f, "module.net.aws_s3_bucket_policy.logs"), None);
    }

    /// The moved module calls the registry module, as the configuration of a repository
    /// whose examples use its root does.
    fn tf_nested(name: &str) -> (Scratch, String, String, String) {
        let (dir, app, plan, shared) = tf_outside(name);
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
        let calls = v["configuration"]["root_module"]["module_calls"]
            .as_object_mut()
            .unwrap();
        let registry = calls.remove("registry").unwrap();
        calls["net"]["module"]["module_calls"] = serde_json::json!({ "registry": registry });
        for m in v["planned_values"]["root_module"]["child_modules"]
            .as_array_mut()
            .unwrap()
        {
            if m["address"] == "module.registry" {
                m["address"] = "module.net.module.registry".into();
                for r in m["resources"].as_array_mut().unwrap() {
                    let a = r["address"]
                        .as_str()
                        .unwrap()
                        .replace("module.registry.", "module.net.module.registry.");
                    r["address"] = a.into();
                }
            }
        }
        std::fs::write(&plan, serde_json::to_string(&v).unwrap()).unwrap();
        (dir, app, plan, shared)
    }

    #[test]
    fn diff_and_fix_to_give_the_same_reasons_for_a_module_that_calls_a_registry_module() {
        let nested = "module.net.module.registry.aws_iam_role.this";
        for (n, scanned) in [("in", true), ("out", false)] {
            let (dir, app, plan, shared) = tf_nested(&format!("tf-nested-{n}"));
            let out = std::path::Path::new(&dir.0)
                .join("out")
                .display()
                .to_string();
            let mut args = vec![app.as_str(), plan.as_str()];
            if scanned {
                args.extend([shared.as_str(), "--source", app.as_str()]);
            }
            let mut diff = args.clone();
            diff.push("--diff");
            let d = tf_scan(&diff);
            let d = plan_of(&d).fixed.as_ref().unwrap();
            let mut copy = args.clone();
            copy.extend(["--fix-to", out.as_str()]);
            let f = tf_scan(&copy);
            let f = plan_of(&f).fixed.as_ref().unwrap();
            assert_eq!(reasons(f), reasons(d), "scanned: {scanned}");
            assert_eq!(f.applied, d.applied, "scanned: {scanned}");
            let want = if scanned {
                "module source is not local"
            } else {
                "module is outside the configuration directory"
            };
            assert_eq!(why_not(f, nested).as_deref(), Some(want));
            assert_eq!(why_not(d, nested).as_deref(), Some(want));
        }
    }

    #[test]
    fn a_finding_has_the_same_id_before_and_after_fix_to_and_in_its_copy() {
        let (dir, app, plan, shared) = tf_outside("tf-copy-ids");
        let before = change_ids(&tf_scan(&[&app, &plan, &shared, "--source", &app]));
        let out = std::path::Path::new(&dir.0)
            .join("out")
            .display()
            .to_string();
        let args = [
            app.as_str(),
            plan.as_str(),
            shared.as_str(),
            "--source",
            app.as_str(),
        ];
        let mut with = args.to_vec();
        with.extend(["--fix-to", out.as_str()]);
        let done = tf_scan(&with);
        assert_eq!(change_ids(&done), before, "--fix-to leaves the report");
        // The plan of the copy is scanned from the larger copy: the same ids.
        let copy = format!("{out}/app/app");
        let copy_root = format!("{out}/app");
        assert!(!before.is_empty());
        assert_eq!(change_ids(&tf_scan(&[&copy, &plan])), before);
        assert_eq!(change_ids(&tf_scan(&[&copy_root, &plan])), before);
    }

    /// A copy of the CDK fixture's app, with its cloud assembly in `cdk.out`.
    fn cdk_copy(name: &str) -> (Scratch, String) {
        let dir = Scratch::new(name);
        copy_dir(
            std::path::Path::new(&fixture("cdk-src/app")),
            &std::path::Path::new(&dir.0).join("app"),
        );
        let app = dir.file("app");
        (dir, app)
    }

    fn read_tree(dir: &str) -> BTreeMap<String, String> {
        fn walk(base: &std::path::Path, at: &std::path::Path, out: &mut BTreeMap<String, String>) {
            for e in std::fs::read_dir(at).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    walk(base, &e.path(), out);
                } else {
                    let rel = e.path().strip_prefix(base).unwrap().display().to_string();
                    out.insert(rel, std::fs::read_to_string(e.path()).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(
            std::path::Path::new(dir),
            std::path::Path::new(dir),
            &mut out,
        );
        out
    }

    /// The ids of the changes a scan reports, as `--accept` reads them.
    fn change_ids(inputs: &[output::InputScan]) -> BTreeSet<String> {
        let scan = output::scan_inputs(
            inputs,
            output::Run {
                tool_version: "0".into(),
                mode: output::Mode::Public,
                input_kind: None,
                source_region: None,
                target_region: "eusc-de-east-1".into(),
                target_account: None,
                crosses_partition: None,
            },
        );
        scan.required_changes
            .iter()
            .flat_map(|g| &g.targets)
            .filter_map(|t| t.id.clone())
            .collect()
    }

    /// The places of the fix-tier targets of a scan, by logical id, path and literal,
    /// with the target's id.
    fn fix_places(inputs: &[output::InputScan]) -> BTreeSet<(String, String, String, String)> {
        let scan = output::scan_inputs(
            inputs,
            output::Run {
                tool_version: "0".into(),
                mode: output::Mode::Public,
                input_kind: None,
                source_region: None,
                target_region: "eusc-de-east-1".into(),
                target_account: None,
                crosses_partition: None,
            },
        );
        scan.required_changes
            .iter()
            .filter(|g| g.tier == remediation::Tier::Fix)
            .flat_map(|g| &g.targets)
            .flat_map(|t| {
                t.places.iter().map(|p| {
                    (
                        t.id.clone().unwrap_or_default(),
                        t.logical_id.clone(),
                        p.path.clone(),
                        p.find.clone().unwrap_or_default(),
                    )
                })
            })
            .collect()
    }

    /// Each place of `f` once, each named by an id and place of the scan before the
    /// fix, each with an edit on a line; returns the places.
    fn checked_places(
        f: &output::Fixed,
        before: &BTreeSet<(String, String, String, String)>,
    ) -> BTreeSet<(String, String, String, String)> {
        let keys: Vec<(String, String, String, String)> = f
            .places
            .iter()
            .map(|p| {
                (
                    p.id.clone().unwrap_or_default(),
                    p.logical_id.clone(),
                    p.path.clone(),
                    p.find.clone().unwrap_or_default(),
                )
            })
            .collect();
        let set: BTreeSet<_> = keys.iter().cloned().collect();
        assert_eq!(set.len(), keys.len(), "each place once: {keys:?}");
        for k in &set {
            assert!(
                before.contains(k),
                "{k:?} is not a place of the scan before"
            );
        }
        assert!(
            f.places
                .iter()
                .all(|p| !p.edits.is_empty() && p.edits.iter().all(|e| e.line > 0)),
            "{:?}",
            f.places
        );
        set
    }

    #[test]
    fn fixed_places_of_a_template_are_its_edits_with_the_line_of_each() {
        let (i, ..) = fixed("fix-template.yaml", &["--diff", "--from", "eu-central-1"]);
        let f = i.fixed.as_ref().unwrap();
        let dir = Scratch::new("fix-places-template");
        let copy = dir.file("template.yaml");
        std::fs::copy(fixture("fix-template.yaml"), &copy).unwrap();
        let plain = assess_inputs(
            &scan_with(&[copy.as_str(), "--quiet", "--from", "eu-central-1"]),
            &|_, t| Ok(offline(t)),
        )
        .unwrap();
        let places = checked_places(f, &fix_places(&plain));
        // A template edit is one place, so every value `fixed` counts is listed once.
        assert_eq!(places.len(), f.applied);
        assert!(f.applied > 0);
        assert!(
            f.places
                .iter()
                .all(|p| p.edits.len() == 1 && p.edits[0].file.ends_with("template.yaml"))
        );
    }

    #[test]
    fn fixed_places_of_a_terraform_plan_name_the_tf_line_of_each_edit() {
        let (_dir, app, plan) = tf_copy("tf-places");
        let before = fix_places(&tf_scan(&[&app, &plan]));
        let inputs = tf_scan(&[&app, &plan, "--diff"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        let places = checked_places(f, &before);
        assert!(places.len() >= f.applied, "{places:?}");
        let edits: BTreeSet<(&str, usize)> = f
            .places
            .iter()
            .flat_map(|p| p.edits.iter().map(|e| (e.file.as_str(), e.line)))
            .collect();
        assert!(
            edits.iter().all(|(file, _)| file.ends_with(".tf")),
            "{edits:?}"
        );
        // Two edits can share a line, one string with a partition and a Region.
        assert!(!edits.is_empty() && edits.len() <= f.applied, "{edits:?}");
        accounted(f, &before);
        // Places that were not made are not listed as fixed.
        for n in &f.not_fixed {
            assert!(
                !f.places
                    .iter()
                    .any(|p| p.logical_id == n.logical_id && Some(&p.path) == n.path.as_ref()),
                "{n:?}"
            );
        }
    }

    /// Every fix-tier place of the scan before is in `fixed_places` or `not_fixed`, and
    /// none is in both.
    fn accounted(f: &output::Fixed, before: &BTreeSet<(String, String, String, String)>) {
        let fixed: BTreeSet<(String, String)> = f
            .places
            .iter()
            .map(|p| (p.logical_id.clone(), p.path.clone()))
            .collect();
        let left: BTreeSet<(String, String)> = f
            .not_fixed
            .iter()
            .filter_map(|n| Some((n.logical_id.clone(), n.path.clone()?)))
            .collect();
        assert!(fixed.is_disjoint(&left), "{fixed:?} {left:?}");
        for (_, l, p, _) in before {
            let k = (l.clone(), p.clone());
            assert!(
                fixed.contains(&k) || left.contains(&k),
                "{k:?} is in no list"
            );
        }
    }

    #[test]
    fn fixed_places_of_a_cdk_app_account_for_every_place_with_not_fixed() {
        let (_dir, app) = cdk_copy("cdk-places");
        let before = fix_places(&tf_scan(&[&app]));
        let inputs = tf_scan(&[&app, "--diff"]);
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        let places = checked_places(f, &before);
        assert!(places.len() >= f.applied && f.applied > 0, "{places:?}");
        assert!(
            f.places
                .iter()
                .flat_map(|p| &p.edits)
                .all(|e| e.file.ends_with(".ts"))
        );
        accounted(f, &before);
        // The shared constant is one edit for two places.
        let shared: Vec<&output::FixedPlace> = f
            .places
            .iter()
            .filter(|p| p.logical_id == "AppStack/First" || p.logical_id == "AppStack/Second")
            .collect();
        assert_eq!(shared.len(), 2);
        assert_eq!(shared[0].edits, shared[1].edits);
    }

    fn tf_scan(args: &[&str]) -> Vec<output::InputScan> {
        assess_inputs(&scan_with(args), &|_, t| Ok(offline(t))).unwrap()
    }

    fn plan_of(inputs: &[output::InputScan]) -> &output::InputScan {
        inputs
            .iter()
            .find(|i| i.path.ends_with("root.json"))
            .unwrap()
    }

    #[test]
    fn fix_edits_the_source_of_a_terraform_plan() {
        let (dir, app, plan) = tf_copy("tf-fix");
        let before = read_tree(&app);
        let inputs = tf_scan(&[&app, &plan, "--fix"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!((f.applied, f.failed), (7, false), "{:?}", f.not_fixed);
        let reasons: Vec<(&str, &str, bool)> = f
            .not_fixed
            .iter()
            .map(|n| (n.logical_id.as_str(), n.reason.as_str(), n.owner_decides))
            .collect();
        assert_eq!(
            reasons,
            [
                (
                    "aws_sns_topic_subscription.from_variable",
                    "value comes from a variable or local",
                    true
                ),
                (
                    "module.registry.aws_iam_role.this",
                    "module source is not local",
                    true
                ),
            ]
        );
        assert!(
            f.regenerate
                .as_deref()
                .is_some_and(|c| c.contains("terraform show -json") && c.contains("/root.json"))
        );
        let after = read_tree(&app);
        let main = &after["main.tf"];
        let part = "${data.aws_partition.current.partition}";
        assert_eq!(main.matches(part).count(), 5, "{main}");
        assert!(main.contains("# the build role\n"));
        assert!(main.contains(&format!("\"arn:{part}:s3:::bucket/$${{aws:username}}/*\"")));
        assert!(main.contains("${data.aws_region.current.region}:111122223333:alias/q"));
        // The variable and the registry module are as they were.
        assert!(main.contains("endpoint  = var.queue_arn"));
        // The data sources are new where the module has none, and reused where it has.
        let data = &after["esc_data.tf"];
        assert!(
            data.contains("data \"aws_partition\" \"current\" {}"),
            "{data}"
        );
        assert!(data.contains("data \"aws_region\" \"current\" {}"));
        assert!(!after.contains_key("modules/net/esc_data.tf"));
        assert!(
            after["modules/net/main.tf"]
                .contains("\"arn:${data.aws_partition.current.partition}:s3:::net-logs\"")
        );
        let changed: Vec<&String> = after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, _)| k)
            .collect();
        assert_eq!(changed, ["esc_data.tf", "main.tf", "modules/net/main.tf"]);
        // The plan is only read, and the other input says what it still needs.
        assert_eq!(
            std::fs::read_to_string(&plan).unwrap(),
            std::fs::read_to_string(fixture("tf-src/plans/root.json")).unwrap()
        );
        assert!(
            inputs
                .iter()
                .any(|i| i.path.ends_with("/app") && i.fixed.is_none())
        );
        drop(dir);
    }

    #[test]
    fn the_json_names_the_directory_git_apply_runs_in_only_for_a_diff() {
        let json = |args: &[&str]| {
            let inputs = tf_scan(args);
            let scan = output::scan_inputs(
                &inputs,
                output::Run {
                    tool_version: "0".into(),
                    mode: output::Mode::Public,
                    input_kind: None,
                    source_region: None,
                    target_region: "eusc-de-east-1".into(),
                    target_account: None,
                    crosses_partition: None,
                },
            );
            let v: serde_json::Value =
                serde_json::from_str(&output::to_json(&scan, false)).unwrap();
            (inputs, v)
        };
        let (dir, app, plan) = tf_copy("tf-apply-from");
        let (inputs, v) = json(&[&app, &plan, "--diff", "--quiet"]);
        let want = plan_of(&inputs)
            .fixed
            .as_ref()
            .unwrap()
            .diff_from
            .clone()
            .unwrap();
        let entry = v["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["path"].as_str().unwrap().ends_with("root.json"))
            .unwrap();
        assert_eq!(entry["apply_from"].as_str(), Some(want.as_str()), "{entry}");
        let (_, v) = json(&[&app, &plan, "--fix", "--quiet"]);
        assert!(
            v["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i.get("apply_from").is_none())
        );
        drop(dir);
    }

    #[test]
    fn diff_of_terraform_source_matches_golden_applies_with_git_and_gives_what_fix_writes() {
        isolated!();
        let (dir, ..) = tf_copy("tf-diff");
        let before = read_tree(&dir.file("app"));
        // The scan runs where the repository is, as the paths are relative to it.
        let inputs = {
            let _cwd = InDir::new(&dir.0);
            tf_scan(&["app", "plans/root.json", "--diff"])
        };
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(read_tree(&dir.file("app")), before, "--diff writes nothing");
        golden("tf-src/fix.golden.diff", &f.diff);
        // The diff applies to the original, from the directory it names, and gives what
        // --fix writes.
        let (dir2, app2, plan2) = tf_copy("tf-diff-fix");
        tf_scan(&[&app2, &plan2, "--fix"]);
        let want = std::fs::canonicalize(&dir.0).unwrap().display().to_string();
        assert_eq!(f.diff_from.as_deref(), Some(want.as_str()));
        match crate::fix::git_apply(&dir.0, &f.diff, true) {
            None => eprintln!("skipped: git is not installed, so git apply is not run"),
            Some(checked) => {
                checked.unwrap_or_else(|e| panic!("git apply --check: {e}\n{}", f.diff));
                crate::fix::git_apply(&dir.0, &f.diff, false)
                    .unwrap()
                    .unwrap();
                assert_eq!(read_tree(&dir.file("app")), read_tree(&app2));
            }
        }
        drop(dir2);
    }

    /// A repository where `modules/net` is a configuration of its own (`modules/net`,
    /// with its plan) and the local module of another (`envs/prod`, with its plan).
    fn tf_shared(name: &str) -> Scratch {
        let dir = Scratch::new(name);
        let base = std::path::Path::new(&dir.0);
        let from = fixture("tf-src");
        let prod = base.join("envs/prod");
        copy_dir(&std::path::Path::new(&from).join("app"), &prod);
        std::fs::create_dir_all(base.join("modules")).unwrap();
        std::fs::rename(prod.join("modules/net"), base.join("modules/net")).unwrap();
        let main = prod.join("main.tf");
        let text = std::fs::read_to_string(&main).unwrap();
        std::fs::write(&main, text.replace("./modules/net", "../../modules/net")).unwrap();
        let plan = std::fs::read_to_string(format!("{from}/plans/root.json")).unwrap();
        std::fs::write(
            prod.join("root.json"),
            plan.replace("./modules/net", "../../modules/net"),
        )
        .unwrap();
        // The module's own plan: its resources are the root's.
        let v: serde_json::Value = serde_json::from_str(&plan).unwrap();
        let net = v["configuration"]["root_module"]["module_calls"]["net"]["module"].clone();
        let mut resources = v["planned_values"]["root_module"]["child_modules"][0].clone();
        for r in resources["resources"].as_array_mut().unwrap() {
            let a = r["address"].as_str().unwrap().replace("module.net.", "");
            r["address"] = a.into();
        }
        let own = serde_json::json!({
            "format_version": "1.2",
            "terraform_version": "1.9.0",
            "configuration": { "root_module": net },
            "planned_values": { "root_module": { "resources": resources["resources"] } },
        });
        std::fs::write(
            base.join("modules/net/root.json"),
            serde_json::to_string(&own).unwrap(),
        )
        .unwrap();
        dir
    }

    #[test]
    fn a_module_that_is_also_a_configuration_is_in_the_diff_once_and_counted_once() {
        isolated!();
        let dir = tf_shared("tf-shared");
        let tree = read_tree(&dir.file(""));
        let scan = |mode: &str| {
            let _cwd = InDir::new(&dir.0);
            tf_scan(&["envs/prod", "modules/net", mode])
        };
        let inputs = scan("--diff");
        assert_eq!(read_tree(&dir.file("")), tree, "--diff writes nothing");
        let diff = inputs
            .iter()
            .filter_map(|i| i.fixed.as_ref())
            .map(|f| f.diff.as_str())
            .collect::<String>();
        let sections = |file: &str| {
            diff.matches(&format!("--- a/{file}\n+++ b/{file}\n"))
                .count()
        };
        assert_eq!(sections("modules/net/main.tf"), 1, "{diff}");
        assert_eq!(sections("envs/prod/main.tf"), 1, "{diff}");
        assert!(!diff.contains("../"), "{diff}");
        // One edit seen through two inputs is one fixed value.
        let counted: usize = inputs
            .iter()
            .filter_map(|i| i.fixed.as_ref())
            .map(|f| f.applied)
            .sum();
        let fixed = scan("--fix");
        let written: usize = fixed
            .iter()
            .filter_map(|i| i.fixed.as_ref())
            .map(|f| f.applied)
            .sum();
        assert_eq!(counted, written, "--diff and --fix count the same values");
        // The diff is what --fix wrote, and git takes it from the directory it names.
        let after = read_tree(&dir.file(""));
        assert_ne!(after, tree);
        let again = tf_shared("tf-shared-apply");
        let from = inputs
            .iter()
            .find_map(|i| i.fixed.as_ref()?.diff_from.clone())
            .unwrap();
        assert_eq!(
            from,
            std::fs::canonicalize(&dir.0).unwrap().display().to_string()
        );
        match crate::fix::git_apply(&again.0, &diff, true) {
            None => eprintln!("skipped: git is not installed, so git apply is not run"),
            Some(checked) => {
                checked.unwrap_or_else(|e| panic!("git apply --check: {e}\n{diff}"));
                crate::fix::git_apply(&again.0, &diff, false)
                    .unwrap()
                    .unwrap();
                assert_eq!(read_tree(&again.file("")), after);
            }
        }
    }

    #[test]
    fn a_diff_of_a_module_outside_the_directory_and_of_a_path_with_a_space_applies_with_git() {
        isolated!();
        // `../shared/net` is in the diff when the scan holds it, by a path under the
        // directory that holds both, and a space in a path is quoted as git reads it.
        let (dir, ..) = tf_outside("tf-diff-outside");
        let spaced = dir.0.join("my app");
        std::fs::rename(dir.0.join("app"), &spaced).unwrap();
        let inputs = {
            let _cwd = InDir::new(&spaced);
            tf_scan(&[
                ".",
                "../plans/root.json",
                "../shared",
                "--source",
                ".",
                "--diff",
            ])
        };
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(f.applied, 7, "{:?}", f.not_fixed);
        assert!(
            f.diff
                .contains("--- \"a/my app/main.tf\"\n+++ \"b/my app/main.tf\"\n"),
            "{}",
            f.diff
        );
        assert!(f.diff.contains("--- a/shared/net/main.tf\n"), "{}", f.diff);
        assert!(!f.diff.contains("../"), "{}", f.diff);
        match crate::fix::git_apply(&dir.0, &f.diff, true) {
            None => eprintln!("skipped: git is not installed, so git apply is not run"),
            Some(checked) => {
                checked.unwrap_or_else(|e| panic!("git apply --check: {e}\n{}", f.diff))
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn fix_to_copies_links_and_hidden_directories_the_build_needs() {
        use std::os::unix::fs::symlink;
        let (dir, app, plan) = tf_copy("tf-copy-links");
        let base = std::path::Path::new(&dir.0);
        let a = base.join("app");
        for (d, f) in [
            (".config/steering", "rules.md"),
            (".git", "HEAD"),
            ("node_modules/p", "x.js"),
            ("docs", "a.md"),
        ] {
            std::fs::create_dir_all(a.join(d)).unwrap();
            std::fs::write(a.join(d).join(f), "x").unwrap();
        }
        std::fs::create_dir_all(base.join("shared")).unwrap();
        std::fs::create_dir_all(base.join("private")).unwrap();
        std::fs::write(base.join("shared/vars.tf"), "# shared\n").unwrap();
        std::fs::write(base.join("private/key.tf"), "# private\n").unwrap();
        symlink("docs/a.md", a.join("inside.md")).unwrap();
        symlink("docs", a.join("docs-link")).unwrap();
        symlink("../shared/vars.tf", a.join("vars.tf")).unwrap();
        symlink("../private/key.tf", a.join("key.tf")).unwrap();
        symlink("node_modules/p", a.join("deps")).unwrap();
        symlink("../gone.tf", a.join("gone.tf")).unwrap();
        let shared = dir.file("shared");
        let out = base.join("out").display().to_string();
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--fix-to", &out]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(f.applied, 7, "{:?}", f.not_fixed);
        // The copy is laid out as the originals are: the configuration and what it
        // links to, under their common directory.
        let copy = base.join("out/app/app");
        assert_eq!(f.written.as_deref(), Some(copy.to_str().unwrap()));
        // Hidden directories are copied, except the repository and Terraform's own.
        assert!(copy.join(".config/steering/rules.md").is_file());
        assert!(!copy.join(".git").exists());
        assert!(!copy.join(".terraform").exists());
        assert!(!copy.join("node_modules").exists());
        // A link whose target is in the copy stays a relative link, and works.
        for l in ["inside.md", "docs-link", "vars.tf"] {
            let meta = std::fs::symlink_metadata(copy.join(l)).unwrap();
            assert!(meta.is_symlink(), "{l}");
        }
        assert_eq!(
            std::fs::read_link(copy.join("inside.md")).unwrap(),
            std::path::Path::new("docs/a.md")
        );
        assert_eq!(
            std::fs::read_link(copy.join("vars.tf")).unwrap(),
            std::path::Path::new("../shared/vars.tf")
        );
        assert!(copy.join("docs-link/a.md").is_file());
        assert_eq!(
            std::fs::read_to_string(copy.join("vars.tf")).unwrap(),
            "# shared\n"
        );
        // Only the linked file of the neighbor is copied, not the neighbor.
        assert!(!base.join("out/app/private").exists());
        // A link to an unscanned file, to a skipped directory or to nothing is left out,
        // and the report names it with its reason.
        for gone in ["key.tf", "deps", "gone.tf"] {
            assert!(
                std::fs::symlink_metadata(copy.join(gone)).is_err(),
                "{gone}"
            );
        }
        let left: Vec<(&str, &str)> = f
            .not_fixed
            .iter()
            .filter(|n| n.logical_id == "*")
            .map(|n| (n.path.as_deref().unwrap(), n.reason.as_str()))
            .collect();
        assert_eq!(
            left,
            [
                ("deps", "link points outside the copy"),
                ("gone.tf", "link points to nothing"),
                ("key.tf", "link points outside the copy"),
            ]
        );
        // The originals are as they were.
        assert!(
            std::fs::symlink_metadata(a.join("vars.tf"))
                .unwrap()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_and_fix_to_agree_when_the_configuration_has_linked_tf_files() {
        let (dir, app, plan) = tf_copy("tf-links");
        let base = std::path::Path::new(&dir.0);
        std::fs::create_dir_all(base.join("shared")).unwrap();
        std::fs::write(
            base.join("shared/vars.tf"),
            "variable \"unused\" {\n  default = 1\n}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared/vars.tf", base.join("app/vars.tf")).unwrap();
        std::os::unix::fs::symlink("../gone/backend.tf", base.join("app/backend.tf")).unwrap();
        let shared = dir.file("shared");
        let before = read_tree(&shared);
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--diff"]);
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!((f.applied, f.failed), (7, false), "{:?}", f.not_fixed);
        assert!(f.diff.contains("main.tf"), "an empty diff is the defect");
        assert_eq!(read_tree(&shared), before);
        // --fix-to makes the same edits.
        let out = base.join("out").display().to_string();
        let inputs = tf_scan(&[&app, &plan, &shared, "--source", &app, "--fix-to", &out]);
        let g = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(g.applied, f.applied);
        // The copy names the links it leaves out; the edits and their reasons are as
        // in the diff.
        let edits = |x: &output::Fixed| {
            x.not_fixed
                .iter()
                .filter(|n| n.logical_id != "*")
                .map(|n| (n.logical_id.clone(), n.reason.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(edits(g), edits(f));
        let copy = read_tree(&base.join("out/app/app").display().to_string());
        assert!(copy["main.tf"].contains("${data.aws_partition.current.partition}"));
        // A link to a file outside every scanned path stops the module.
        let inputs = tf_scan(&[&app, &plan, "--fix"]);
        let h = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(h.applied, 1, "only the module of its own directory");
        assert_eq!(
            why_not(h, "aws_codebuild_project.unique").as_deref(),
            Some("a .tf file is a link to a file outside the scanned paths")
        );
        assert_eq!(read_tree(&shared), before);
    }

    #[test]
    fn fix_to_copies_the_configuration_without_dependencies_and_edits_the_copy() {
        let (dir, app, plan) = tf_copy("tf-fix-to");
        let base = std::path::Path::new(&dir.0);
        for d in ["node_modules/p", ".terraform/modules", "build"] {
            std::fs::create_dir_all(base.join("app").join(d)).unwrap();
            std::fs::write(base.join("app").join(d).join("x.tf"), "x").unwrap();
        }
        std::fs::write(base.join("app/terraform.tfstate"), "{}").unwrap();
        let before = read_tree(&app);
        let out = base.join("out").display().to_string();
        let inputs = tf_scan(&[&app, &plan, "--fix-to", &out]);
        assert_eq!(read_tree(&app), before, "the original stays");
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        assert_eq!(f.applied, 7);
        assert_eq!(f.written.as_deref(), Some(format!("{out}/app").as_str()));
        let copy = read_tree(&format!("{out}/app"));
        assert_eq!(
            copy.keys().map(String::as_str).collect::<Vec<_>>(),
            ["esc_data.tf", "main.tf", "modules/net/main.tf"]
        );
        assert!(copy["main.tf"].contains("${data.aws_partition.current.partition}"));
    }

    #[test]
    fn a_regenerated_plan_has_no_fix_left_but_the_ones_not_made_and_keeps_every_other_id() {
        let (dir, app, plan) = tf_copy("tf-rescan");
        let first = tf_scan(&[&app, &plan]);
        let ids_before = change_ids(&first);
        let fixes_before = fixes_left(report_of(plan_of(&first))).len();
        tf_scan(&[&app, &plan, "--fix"]);
        // The plan the edited source gives, at the same path.
        std::fs::copy(fixture("tf-src/plans/root-after.json"), &plan).unwrap();
        let again = tf_scan(&[&app, &plan]);
        let left: Vec<&str> = fixes_left(report_of(plan_of(&again)))
            .iter()
            .map(|c| c.logical_id.as_str())
            .collect();
        assert_eq!(
            left,
            [
                "aws_sns_topic_subscription.from_variable",
                "module.registry.aws_iam_role.this"
            ],
            "was {fixes_before}"
        );
        // No finding has a new id, and the ones the fix did not resolve have theirs.
        let ids_after = change_ids(&again);
        assert!(
            !ids_after.is_empty() && ids_after.is_subset(&ids_before),
            "{ids_after:?} {ids_before:?}"
        );
        drop(dir);
    }

    #[test]
    fn a_plan_without_its_configuration_is_not_fixed_and_source_names_it() {
        let (dir, app, plan) = tf_copy("tf-source");
        // The plan alone: no directory to pair with.
        let alone = tf_scan(&[&plan, "--diff"]);
        let f = alone[0].fixed.as_ref().unwrap();
        assert_eq!(f.applied, 0);
        assert!(
            f.not_fixed[0].reason.contains("--source"),
            "{:?}",
            f.not_fixed
        );
        // A plan under another name is paired by --source.
        let named = dir.file("plans/other.json");
        std::fs::rename(&plan, &named).unwrap();
        let inputs = tf_scan(&[&named, "--diff", "--source", &app]);
        let f = inputs[0].fixed.as_ref().unwrap();
        assert_eq!(f.applied, 7, "{:?}", f.not_fixed);
        assert!(f.diff.contains("esc_data.tf"));
        assert!(
            f.regenerate
                .as_deref()
                .is_some_and(|c| c.contains("/other.json"))
        );
        let e = run_scan(&scan_with(&[&named, "--source", &app, "--quiet"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("--source needs"), "{e}");
    }

    #[test]
    fn a_failure_to_fix_is_reported_without_the_prefix_of_the_error() {
        assert_eq!(
            fix_failure(&ScanError::Input("cannot write a: full".into())),
            "cannot write a: full"
        );
        assert!(fix_failure(&ScanError::DataSource("x".into())).contains("data source"));
    }

    #[test]
    fn a_configuration_that_cannot_be_written_is_reported_and_left_as_it_was() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, app, plan) = tf_copy("tf-ro");
        let base = std::path::Path::new(&dir.0);
        let before = read_tree(&app);
        let net = base.join("app/modules/net");
        std::fs::set_permissions(&net, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(net.join("main.tf"), std::fs::Permissions::from_mode(0o444))
            .unwrap();
        let inputs = assess_inputs(&scan_with(&[&app, &plan, "--fix"]), &|_, t| Ok(offline(t)));
        std::fs::set_permissions(&net, std::fs::Permissions::from_mode(0o755)).unwrap();
        let inputs = inputs.unwrap();
        let f = plan_of(&inputs).fixed.as_ref().unwrap();
        // Root can write anywhere; the check is only meaningful as a normal user.
        if f.failed {
            assert!(
                f.not_fixed[0].reason.starts_with("cannot write"),
                "{:?}",
                f.not_fixed
            );
            // Nothing is half edited.
            assert_eq!(read_tree(&app), before);
        }
    }

    fn cdk_input(inputs: &[output::InputScan]) -> &output::InputScan {
        inputs.iter().find(|i| i.path.ends_with("cdk.out")).unwrap()
    }

    #[test]
    fn identical_copies_beyond_the_report_are_listed_apart_and_a_log_line_is_not_edited() {
        let (_dir, app) = cdk_copy("cdk-extra");
        let head = "import { Stack } from 'aws-cdk-lib';\n";
        let arn = "'arn:aws:iam::111122223333:role/unique'";
        std::fs::write(
            std::path::Path::new(&app).join("lib/log.ts"),
            format!("{head}console.log({arn});\n"),
        )
        .unwrap();
        std::fs::write(
            std::path::Path::new(&app).join("lib/extra.ts"),
            format!("{head}export const other = {arn};\n"),
        )
        .unwrap();
        let inputs = tf_scan(&[&app, "--fix"]);
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        assert!(
            f.not_fixed.iter().all(|n| n.logical_id != "Unique"),
            "{:?}",
            f.not_fixed
        );
        let log = std::fs::read_to_string(std::path::Path::new(&app).join("lib/log.ts")).unwrap();
        assert!(log.contains(arn), "a log line keeps its text: {log}");
        let extra =
            std::fs::read_to_string(std::path::Path::new(&app).join("lib/extra.ts")).unwrap();
        assert!(extra.contains("${Aws.PARTITION}"), "{extra}");
        assert_eq!(f.also_edited.len(), 1, "{:?}", f.also_edited);
        assert!(f.also_edited[0].file.ends_with("lib/extra.ts"));
        assert_eq!(f.also_edited[0].line, 2);
        // They are not places the edits resolve.
        assert!(
            f.places
                .iter()
                .flat_map(|p| &p.edits)
                .all(|e| !e.file.ends_with("lib/extra.ts"))
        );
        let scan = output::scan_inputs(
            &inputs,
            output::Run {
                tool_version: "0".into(),
                mode: output::Mode::Public,
                input_kind: None,
                source_region: None,
                target_region: "eusc-de-east-1".into(),
                target_account: None,
                crosses_partition: None,
            },
        );
        let json = serde_json::to_value(&scan).unwrap();
        let listed = &json["inputs"][0]["also_edited"];
        assert_eq!(listed[0]["line"], 2, "{json}");
        let text = crate::summary::fix_line(&scan, true, None);
        assert!(
            text.contains("1 literal with the same string, in no place of the report, was edited"),
            "{text}"
        );
    }

    #[test]
    fn fix_edits_the_source_of_a_cdk_app() {
        let (_dir, app) = cdk_copy("cdk-fix");
        let before = read_tree(&app);
        let inputs = tf_scan(&[&app, "--fix"]);
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        assert_eq!((f.applied, f.failed), (3, false), "{:?}", f.not_fixed);
        let reasons: Vec<(&str, &str, bool)> = f
            .not_fixed
            .iter()
            .map(|n| (n.logical_id.as_str(), n.reason.as_str(), n.owner_decides))
            .collect();
        assert_eq!(
            reasons,
            [
                ("AppStack/FromContext", "not found in source", true),
                (
                    "AppStack/Guarded",
                    "value used in a condition or key",
                    false
                ),
            ]
        );
        assert!(
            f.regenerate
                .as_deref()
                .is_some_and(|c| c.ends_with("npx cdk synth"))
        );
        let after = read_tree(&app);
        let stack = &after["lib/app-stack.ts"];
        assert!(
            stack.contains("import { Stack, Aws } from 'aws-cdk-lib';\n"),
            "{stack}"
        );
        assert!(
            stack.contains("role: `arn:${Aws.PARTITION}:iam::111122223333:role/unique`,"),
            "{stack}"
        );
        assert!(
            stack.contains("role: `arn:${Aws.PARTITION}:iam::111122223333:role/\\${bucket}`,"),
            "{stack}"
        );
        assert!(
            stack.contains(
                "const SHARED_ROLE = `arn:${Aws.PARTITION}:iam::111122223333:role/shared`;"
            ),
            "{stack}"
        );
        assert!(stack.contains("guard === 'arn:aws:iam::111122223333:role/guard'"));
        // The test, the context and the assembly are as they were.
        let changed: Vec<&String> = after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, _)| k)
            .collect();
        assert_eq!(changed, ["lib/app-stack.ts"]);
    }

    #[test]
    fn a_library_string_has_its_own_reason_when_the_cdk_flag_is_true() {
        let (_dir, app) = cdk_copy("cdk-flag");
        let json = std::path::Path::new(&app).join("cdk.json");
        let text = std::fs::read_to_string(&json).unwrap();
        let text = text.replacen(
            "\"context\": {",
            r#""context": {"@aws-cdk/core:enablePartitionLiterals": true,"#,
            1,
        );
        std::fs::write(&json, text).unwrap();
        let inputs = tf_scan(&[&app, "--diff"]);
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        let from_context = f
            .not_fixed
            .iter()
            .find(|n| n.logical_id == "AppStack/FromContext")
            .unwrap();
        assert_eq!(
            (from_context.reason.as_str(), from_context.owner_decides),
            (crate::fix::cdk::LIBRARY_STRING, true)
        );
    }

    #[test]
    fn diff_of_cdk_source_matches_golden_and_applies_with_git() {
        isolated!();
        let (dir, app) = cdk_copy("cdk-diff");
        let before = read_tree(&app);
        let inputs = {
            let _cwd = InDir::new(&dir.0);
            tf_scan(&["app", "--diff"])
        };
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        assert_eq!(read_tree(&app), before, "--diff writes nothing");
        golden("cdk-src/fix.golden.diff", &f.diff);
        let (_dir2, app2) = cdk_copy("cdk-diff-fix");
        tf_scan(&[&app2, "--fix"]);
        match crate::fix::git_apply(&dir.0, &f.diff, false) {
            None => eprintln!("skipped: git is not installed, so git apply is not run"),
            Some(done) => {
                done.unwrap_or_else(|e| panic!("git apply: {e}\n{}", f.diff));
                assert_eq!(read_tree(&app), read_tree(&app2));
            }
        }
    }

    #[test]
    fn fix_to_copies_the_app_without_dependencies_or_output() {
        let (dir, app) = cdk_copy("cdk-fix-to");
        let base = std::path::Path::new(&dir.0);
        std::fs::create_dir_all(base.join("app/node_modules/p")).unwrap();
        std::fs::write(base.join("app/node_modules/p/i.ts"), "x").unwrap();
        let before = read_tree(&app);
        let out = base.join("out").display().to_string();
        let inputs = tf_scan(&[&app, "--fix-to", &out]);
        assert_eq!(read_tree(&app), before, "the original stays");
        let f = cdk_input(&inputs).fixed.as_ref().unwrap();
        assert_eq!(f.written.as_deref(), Some(format!("{out}/app").as_str()));
        let copy = read_tree(&format!("{out}/app"));
        assert_eq!(
            copy.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "bin/app.ts",
                "cdk.json",
                "lib/app-stack.ts",
                "package.json",
                "test/app.test.ts"
            ]
        );
        assert!(copy["lib/app-stack.ts"].contains("${Aws.PARTITION}"));
    }

    #[test]
    fn a_resynthesized_app_has_no_fix_left_but_the_ones_not_made_and_keeps_every_other_id() {
        let (_dir, app) = cdk_copy("cdk-rescan");
        let first = tf_scan(&[&app]);
        let ids_before = change_ids(&first);
        tf_scan(&[&app, "--fix"]);
        std::fs::copy(
            fixture("cdk-src/after/AppStack.template.json"),
            std::path::Path::new(&app).join("cdk.out/AppStack.template.json"),
        )
        .unwrap();
        let again = tf_scan(&[&app]);
        let left: Vec<&str> = fixes_left(report_of(cdk_input(&again)))
            .iter()
            .map(|c| c.logical_id.as_str())
            .collect();
        assert_eq!(
            left,
            [
                "AppStack/First",
                "AppStack/FromContext",
                "AppStack/Guarded",
                "AppStack/Second"
            ]
        );
        let ids_after = change_ids(&again);
        assert!(
            !ids_after.is_empty() && ids_after.is_subset(&ids_before),
            "{ids_after:?} {ids_before:?}"
        );
    }

    #[test]
    fn an_assembly_without_its_app_is_not_fixed_and_source_names_it() {
        let (dir, app) = cdk_copy("cdk-source");
        let asm = dir.file("asm");
        copy_dir(
            &std::path::Path::new(&app).join("cdk.out"),
            std::path::Path::new(&asm),
        );
        let alone = tf_scan(&[&asm, "--diff"]);
        let f = alone[0].fixed.as_ref().unwrap();
        assert_eq!(f.applied, 0);
        assert!(
            f.not_fixed[0].reason.contains("--source"),
            "{:?}",
            f.not_fixed
        );
        let inputs = tf_scan(&[&asm, "--diff", "--source", &app]);
        assert_eq!(inputs[0].fixed.as_ref().unwrap().applied, 3);
    }

    #[test]
    fn the_summary_of_a_cdk_fix_says_to_synthesize_again() {
        let (_dir, app) = cdk_copy("cdk-summary");
        let inputs = tf_scan(&[&app, "--fix"]);
        let scan = output::scan_inputs(
            &inputs,
            output::Run {
                tool_version: "0".into(),
                mode: output::Mode::Public,
                input_kind: None,
                source_region: None,
                target_region: "eusc-de-east-1".into(),
                target_account: None,
                crosses_partition: None,
            },
        );
        let line = crate::summary::fix_line(&scan, true, None);
        assert!(
            line.starts_with("Fixed 3 values in the source of 1 input;"),
            "{line}"
        );
        assert!(line.contains("npx cdk synth"), "{line}");
    }

    #[test]
    fn the_summary_of_a_source_fix_says_to_make_the_plan_again() {
        let (_dir, app, plan) = tf_copy("tf-summary");
        let inputs = tf_scan(&[&app, &plan, "--fix"]);
        let scan = output::scan_inputs(
            &inputs,
            output::Run {
                tool_version: "0".into(),
                mode: output::Mode::Public,
                input_kind: None,
                source_region: None,
                target_region: "eusc-de-east-1".into(),
                target_account: None,
                crosses_partition: None,
            },
        );
        let line = crate::summary::fix_line(&scan, true, None);
        assert!(
            line.starts_with("Fixed 7 values in the source of 1 input;"),
            "{line}"
        );
        assert!(
            line.contains("2 edits not made") && line.contains("terraform show -json"),
            "{line}"
        );
        assert!(!line.contains("template"));
    }

    /// Fixes a copy of a public AWS Solutions template against the live sources. Run
    /// with `cargo test -- --ignored`.
    #[test]
    #[ignore = "network"]
    fn live_fix_of_an_aws_solutions_template() -> std::result::Result<(), String> {
        const URL: &str = "https://solutions-reference.s3.amazonaws.com/serverless-image-handler/latest/serverless-image-handler.template";
        let text = reqwest::blocking::get(URL)
            .and_then(reqwest::blocking::Response::error_for_status)
            .and_then(reqwest::blocking::Response::text)
            .map_err(|e| format!("cannot download {URL}: {e}"))?;
        let dir = Scratch::new("solutions");
        let input = dir.file("solution.template");
        std::fs::write(&input, text).map_err(|e| e.to_string())?;
        let args = scan_with(&[&input, "--fix", "--from", "eu-west-1", "--quiet"]);
        let inputs = assess_inputs(&args, &fetch).map_err(|e| format!("scan failed: {e}"))?;
        if inputs[0].fixed.as_ref().is_none_or(|f| f.applied == 0) {
            return Err(format!("no edit was applied to {URL}"));
        }
        let written = std::fs::read_to_string(&input).map_err(|e| e.to_string())?;
        serde_json::from_str::<serde_json::Value>(&written)
            .map_err(|e| format!("the edited template is not valid JSON: {e}"))?;
        Ok(())
    }
}
