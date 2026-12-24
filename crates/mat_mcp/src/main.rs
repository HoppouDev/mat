//! An MCP server over stdio for the `mat` library.
//!
//! It never writes to a target, as AGENTS.md requires.

#![forbid(unsafe_code)]

use std::io::BufReader;

mod allow;
mod rpc;
mod search;
#[cfg(test)]
mod tests;
mod tools;

fn main() -> anyhow::Result<()> {
    // Stdout carries only MCP messages, so logs go to stderr.
    tracing_subscriber::fmt()
        .compact()
        .without_time()
        .with_writer(std::io::stderr)
        .init();
    let allow = allow::Allow::from_args(std::env::args().skip(1))?;
    rpc::serve(BufReader::new(std::io::stdin()), std::io::stdout(), allow)?;
    Ok(())
}
