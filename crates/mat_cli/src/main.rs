//! The `mat` command line. Only `mat write` changes a target (hard rule 1).

use clap::Parser;

mod args;
mod commands;
mod output;
mod session;

use args::{Cli, Cmd};
use commands::{Ctx, PtrscanArgs};
use mat::Resolve;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .without_time()
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let ctx = Ctx {
        json: cli.json,
        ptr_size: cli.ptr_size,
    };
    match &cli.cmd {
        Cmd::Maps { target } => commands::maps(&ctx, target),
        Cmd::Modules { target } => commands::modules(&ctx, target),
        Cmd::Ps { name } => commands::ps(&ctx, name.as_deref()),
        Cmd::Read {
            target,
            addr,
            count,
            r#type,
        } => commands::read(&ctx, target, addr, *count, *r#type),
        Cmd::Inspect { target, addr, len } => commands::inspect(&ctx, target, addr, *len),
        Cmd::Disasm {
            target,
            addr,
            count,
        } => commands::disasm(&ctx, target, addr, *count),
        Cmd::Write {
            target,
            addr,
            value,
            r#type,
        } => commands::write(&ctx, target, addr, value, *r#type),
        Cmd::Dump { target, out } => commands::dump(&ctx, target, out),
        Cmd::Offset { file, offset } => commands::offset(file, *offset),
        Cmd::Scan {
            target,
            cond,
            args,
            r#type,
            cands,
        } => commands::scan(&ctx, target, cond, args, *r#type, cands),
        Cmd::Filter {
            cond,
            tolerance,
            cands,
        } => commands::filter(&ctx, cond, *tolerance, cands),
        Cmd::Undo { cands } => commands::undo(&ctx, cands),
        Cmd::Status { cands } => commands::status(&ctx, cands),
        Cmd::Find {
            target,
            pattern,
            text,
            utf16,
            args,
        } => commands::find(&ctx, target, pattern, *text, *utf16, args),
        Cmd::Sig {
            target,
            module,
            pattern,
            rip,
            abs,
        } => {
            let how = match (rip, abs) {
                (Some((field, len)), _) => Resolve::Rip {
                    field: *field,
                    len: *len,
                },
                (_, Some(field)) => Resolve::Abs { field: *field },
                _ => Resolve::Here,
            };
            commands::sig(&ctx, target, module, pattern, how)
        }
        Cmd::Makesig {
            target,
            addr,
            module,
        } => commands::makesig(&ctx, target, addr, module.as_deref()),
        Cmd::Watch {
            target,
            addr,
            count,
            r#type,
            interval_ms,
        } => commands::watch(&ctx, target, addr, *r#type, *count, *interval_ms),
        Cmd::Refs {
            target,
            addr,
            max_offset,
            all_regions,
        } => commands::refs(&ctx, target, addr, *max_offset, *all_regions),
        Cmd::Ptrscan {
            target,
            addr,
            depth,
            max_offset,
            limit,
            all_regions,
            out,
            verify,
        } => {
            let a = PtrscanArgs {
                depth: *depth,
                max_offset: *max_offset,
                limit: *limit,
                all_regions: *all_regions,
                out,
                verify: *verify,
            };
            commands::ptrscan(&ctx, target, addr, &a)
        }
        Cmd::Resolve {
            target,
            addr,
            count,
            r#type,
        } => commands::resolve(&ctx, target, addr, *count, *r#type),
        Cmd::Completions { shell } => {
            commands::completions(*shell);
            Ok(())
        }
    }
}
