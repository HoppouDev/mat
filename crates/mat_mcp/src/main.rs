//! `mat-mcp`: an MCP server over stdio for the `mat` library. It never writes to a target (see AGENTS.md).

mod rpc;
mod search;
#[cfg(test)]
mod tests;
mod tools;

fn main() -> anyhow::Result<()> {
    // stdout carries only MCP messages, so logs go to stderr
    tracing_subscriber::fmt()
        .compact()
        .without_time()
        .with_writer(std::io::stderr)
        .init();
    rpc::serve(std::io::stdin().lock(), std::io::stdout())?;
    Ok(())
}
