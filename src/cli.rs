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
    /// then report on the edited templates. CDK and Terraform inputs and stdin are not
    /// edited; the agent skill applies their fixes in the source.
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
                let fixing = args.fix || args.diff || args.fix_to.is_some();
                if fixing && f.path == "-" {
                    fixed = Some(output::Fixed::none(
                        "standard input is not a file to edit; scan the file instead".into(),
                        false,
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
                        Err(e) => fixed = Some(output::Fixed::none(e.to_string(), true)),
                    }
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
    Ok(out)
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
        diff: String::new(),
        written: None,
        failed: false,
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
        out.diff = crate::fix::diff(path, &text, &done.text);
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
            f.diff.starts_with("--- /") && f.diff.contains("\n@@ -"),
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
        let mut lines: Vec<String> = before.split_inclusive('\n').map(String::from).collect();
        let mut at = 0;
        for l in f.diff.lines().skip(2) {
            if let Some(h) = l.strip_prefix("@@ -") {
                at = h.split(',').next().unwrap().parse::<usize>().unwrap() - 1;
            } else if let Some(new) = l.strip_prefix('+') {
                lines[at - 1] = format!("{new}\n");
            } else if l.starts_with(' ') || l.starts_with('-') {
                at += usize::from(l.starts_with(' ') || l.starts_with('-'));
            }
        }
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
    fn fix_leaves_cdk_and_terraform_inputs_alone() {
        let inputs = assess_inputs(&scan_with(&[&fixture("tf-plan.json"), "--fix"]), &|_, t| {
            Ok(offline(t))
        })
        .unwrap();
        assert!(inputs[0].fixed.is_none());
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
