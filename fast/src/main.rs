mod cli;
mod collector;
mod cpu;
mod daemon;
mod daemon_storage;
mod diagnose;
mod incident_contract;
mod incident_store;
mod incidents;
mod io;
mod io_request_layout;
mod json;
mod json_payloads;
mod latency;
mod memory;
mod network;
mod offcpu;
mod output;
mod process;
mod progress;
mod runtime;
mod scoring;
mod stats;
mod symbolize;
mod tcp;
mod tcp_ownership;
mod tracepoint_layout;
mod trigger;
mod utc;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Sched(args) => collector::run(args),
        Command::Cpu(args) => cpu::run(args),
        Command::Io(args) => io::run(args),
        Command::Net(args) => network::run(args),
        Command::OffCpu(args) => offcpu::run(args),
        Command::Memory(args) => memory::run(args),
        Command::Diagnose(args) => diagnose::run(args),
        Command::Daemon(args) => daemon::run(args),
        Command::Incidents(args) => incidents::run(args.command),
        Command::Debug(args) => tcp_ownership::run_debug(args),
    }
}
