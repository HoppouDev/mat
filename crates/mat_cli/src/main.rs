//! The `mat` command line.
//!
//! Only `mat write` changes a target (hard rule 1).

#![forbid(unsafe_code)]

use clap::Parser;

mod args;
mod commands;
mod files;
mod output;

use args::{Cli, Cmd};
use commands::{Ctx, Format};

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .without_time()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let ctx = Ctx {
        format: if cli.json { Format::Json } else { Format::Text },
        width: cli.width,
    };
    run(&ctx, &cli.cmd)
}

/// Runs one subcommand.
fn run(ctx: &Ctx, cmd: &Cmd) -> anyhow::Result<()> {
    match cmd {
        Cmd::Maps(a) => commands::maps(ctx, a),
        Cmd::Modules(a) => commands::modules(ctx, a),
        Cmd::Symbols(a) => commands::symbols(ctx, a),
        Cmd::Classes(a) => commands::classes(ctx, a),
        Cmd::Objects(a) => commands::objects(ctx, a),
        Cmd::Ps(a) => commands::ps(ctx, a),
        Cmd::Read(a) => commands::read(ctx, a),
        Cmd::Inspect(a) => commands::inspect(ctx, a),
        Cmd::Disasm(a) => commands::disasm(ctx, a),
        Cmd::Write(a) => commands::write(ctx, a),
        Cmd::Patch(a) => commands::patch(ctx, a),
        Cmd::Dump(a) => commands::dump(ctx, a),
        Cmd::Offset(a) => commands::offset(a),
        Cmd::Scan(a) => commands::scan(ctx, a),
        Cmd::Filter(a) => commands::filter(ctx, a),
        Cmd::Undo(a) => commands::undo(ctx, a),
        Cmd::Status(a) => commands::status(ctx, a),
        Cmd::Find(a) => commands::find(ctx, a),
        Cmd::Sig(a) => commands::sig(ctx, a),
        Cmd::Makesig(a) => commands::makesig(ctx, a),
        Cmd::Watch(a) => commands::watch(ctx, a),
        Cmd::Refs(a) => commands::refs(ctx, a),
        Cmd::Ptrscan(a) => commands::ptrscan(ctx, a),
        Cmd::Resolve(a) => commands::resolve(ctx, a),
        Cmd::Completions(a) => {
            commands::completions(a);
            Ok(())
        }
    }
}
