mod account;
mod account_iac;
mod cdk_app;
mod cli;
mod compare;
mod coverage;
mod depth;
mod deviation;
mod discover;
mod error;
mod extractor;
mod fix;
mod locate;
mod matcher;
mod mitigations;
mod model;
mod output;
mod plan;
mod provider;
mod reader;
mod remediation;
mod report;
mod rules;
mod sam;
mod sarif;
mod services;
mod summary;
#[cfg(test)]
mod test_inputs;
mod tui;
mod type_mapper;
mod workloads;

fn main() {
    std::process::exit(cli::run());
}
