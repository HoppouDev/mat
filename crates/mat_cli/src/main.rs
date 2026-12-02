//! `mat` command line: argument parsing, the candidates file, and output formatting around the
//! `mat` library, which does the memory reading.

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use mat::{Cand, Module};

#[derive(Parser)]
#[command(name = "mat", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List readable memory regions
    Maps { pid: i32 },
    /// Hex-dump <len> bytes at <addr> (0x... hex accepted)
    Read {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(value_parser = parse_num)]
        len: usize,
    },
    /// Dump every readable region to one file of records: start u64 LE, len u64 LE, len bytes
    Dump {
        pid: i32,
        #[arg(short, long, default_value = "dump.bin")]
        out: PathBuf,
    },
    /// Translate a byte offset in a dump file (e.g. from a hex editor) to the process address
    Offset {
        file: PathBuf,
        #[arg(value_parser = parse_num)]
        offset: usize,
    },
    /// Find every 4-byte-aligned f32 in [min, max] and save them as candidates
    Scan {
        pid: i32,
        #[arg(allow_negative_numbers = true)]
        min: f32,
        #[arg(allow_negative_numbers = true)]
        max: f32,
        #[arg(short, long, default_value = "cands.txt")]
        cands: PathBuf,
    },
    /// Re-read saved candidates and keep those matching a condition
    Filter {
        pid: i32,
        #[command(subcommand)]
        cond: CondArg,
        #[arg(short, long, default_value = "cands.txt", global = true)]
        cands: PathBuf,
    },
    /// Print <count> f32s at <addr> whenever they change (Ctrl-C to stop)
    Watch {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(short = 'n', long, default_value_t = 3)]
        count: usize,
        #[arg(long, default_value_t = 100)]
        interval_ms: u64,
    },
    /// Find pointers to [addr - max-offset, addr]; ones inside a module (static) are listed first
    Refs {
        pid: i32,
        #[arg(value_parser = parse_num)]
        addr: usize,
        #[arg(long, default_value = "0x1000", value_parser = parse_num)]
        max_offset: usize,
    },
    /// Follow a pointer chain: start at <start> (module+0xoff or an address), then for each offset
    /// read the pointer there and add the offset; prints <count> f32s at the result
    Chain {
        pid: i32,
        start: String,
        #[arg(value_parser = parse_num)]
        offsets: Vec<usize>,
        #[arg(short = 'n', long, default_value_t = 3)]
        count: usize,
    },
}

#[derive(Subcommand, Clone, Copy)]
enum CondArg {
    /// Value is now in [min, max]
    Range {
        #[arg(allow_negative_numbers = true)]
        min: f32,
        #[arg(allow_negative_numbers = true)]
        max: f32,
    },
    /// Value differs from the last scan/filter
    Changed,
    /// Value is the same as the last scan/filter
    Unchanged,
    /// Value is larger than at the last scan/filter
    Increased,
    /// Value is smaller than at the last scan/filter
    Decreased,
}

impl From<CondArg> for mat::Cond {
    fn from(c: CondArg) -> Self {
        match c {
            CondArg::Range { min, max } => mat::Cond::Range { min, max },
            CondArg::Changed => mat::Cond::Changed,
            CondArg::Unchanged => mat::Cond::Unchanged,
            CondArg::Increased => mat::Cond::Increased,
            CondArg::Decreased => mat::Cond::Decreased,
        }
    }
}

/// Decimal or `0x` hex.
fn parse_num(s: &str) -> Result<usize, std::num::ParseIntError> {
    match s.strip_prefix("0x") {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => s.parse(),
    }
}

/// `module+0xoff` (resolved against the target's loaded modules) or a plain address.
fn parse_start(mods: &[Module], start: &str) -> anyhow::Result<usize> {
    // rsplit: module names can contain '+' (libstdc++.so.6)
    Ok(match start.rsplit_once('+') {
        Some((name, off)) => {
            let off = parse_num(off).with_context(|| format!("bad offset {off}"))?;
            let base = mat::find_module(mods, name)?.base;
            base.checked_add(off)
                .with_context(|| format!("{base:#x} + {off:#x} overflows"))?
        }
        None => parse_num(start).with_context(|| format!("bad address {start}"))?,
    })
}

/// `module+0xoff` label for an address inside a module image.
fn module_label(mods: &[Module], addr: usize) -> Option<String> {
    let (md, off) = mat::module_offset(mods, addr)?;
    Some(format!("{}+{off:#x}", md.name()))
}

fn hexdump(base: usize, data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:#014x}  {:<47}  {ascii}", base + i * 16, hex.join(" "));
    }
}

/// Formats raw bytes as space-separated f32s.
fn floats(buf: &[u8]) -> String {
    let vals: Vec<String> = buf
        .chunks_exact(4)
        .map(|b| f32::from_ne_bytes(b.try_into().unwrap()).to_string())
        .collect();
    vals.join("  ")
}

/// Candidates file: one `<hex addr> <f32>` line per candidate.
/// Written to `<path>.tmp` and renamed over, so a failed write keeps the old candidates.
fn save_cands(path: &PathBuf, cands: &[Cand]) -> anyhow::Result<()> {
    let mut tmp = path.clone().into_os_string();
    tmp.push(".tmp");
    let mut out = std::io::BufWriter::new(
        File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?,
    );
    for (addr, v) in cands {
        writeln!(out, "{addr:#x} {v}")?; // f32 Display round-trips exactly
    }
    out.flush()?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    if cands.len() <= 20 {
        for (addr, v) in cands {
            println!("{addr:#014x} {v}");
        }
    }
    tracing::info!("{} candidates saved to {}", cands.len(), path.display());
    Ok(())
}

fn load_cands(path: &PathBuf) -> anyhow::Result<Vec<Cand>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.lines()
        .map(|line| {
            let (addr, v) = line.split_once(' ').context("expected `<addr> <value>`")?;
            Ok((parse_num(addr)?, v.parse()?))
        })
        .collect::<anyhow::Result<_>>()
        .with_context(|| format!("parsing {}", path.display()))
}

async fn watch(pid: i32, addr: usize, count: usize, interval_ms: u64) -> anyhow::Result<()> {
    let mut last = Vec::new();
    loop {
        let buf = mat::read_mem(pid, addr, count * 4)?;
        if buf.len() < count * 4 {
            anyhow::bail!(
                "{addr:#x}: only {} of {} bytes readable",
                buf.len(),
                count * 4
            );
        }
        // compare bytes, not floats, so a NaN doesn't count as a change every tick
        if buf != last {
            println!("{}", floats(&buf));
            last = buf;
        }
        tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().compact().without_time().init();

    match Cli::parse().cmd {
        Cmd::Maps { pid } => {
            for m in mat::readable_maps(pid)? {
                let (start, end) = m.address;
                println!(
                    "{start:#014x}-{end:#014x} {:>8} {:?}",
                    end - start,
                    m.pathname
                );
            }
        }
        Cmd::Read { pid, addr, len } => hexdump(addr, &mat::read_mem(pid, addr, len)?),
        Cmd::Dump { pid, out } => {
            let mut file =
                File::create(&out).with_context(|| format!("creating {}", out.display()))?;
            let total = mat::dump(pid, &mut file)?;
            tracing::info!("dumped {total} bytes to {}", out.display());
        }
        Cmd::Offset { file, offset } => {
            let mut f = File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            println!("{:#x}", mat::offset_to_addr(&mut f, offset as u64)?);
        }
        Cmd::Scan {
            pid,
            min,
            max,
            cands,
        } => save_cands(&cands, &mat::scan(pid, min, max)?)?,
        Cmd::Filter { pid, cond, cands } => {
            let kept = mat::filter(pid, load_cands(&cands)?, cond.into())?;
            save_cands(&cands, &kept)?
        }
        Cmd::Watch {
            pid,
            addr,
            count,
            interval_ms,
        } => watch(pid, addr, count, interval_ms).await?,
        Cmd::Refs {
            pid,
            addr,
            max_offset,
        } => {
            let mods = mat::modules(pid)?;
            let mut hits: Vec<_> = mat::refs(pid, addr, max_offset)?
                .into_iter()
                .map(|(loc, ptr)| (module_label(&mods, loc), loc, ptr))
                .collect();
            hits.sort_by_key(|(m, loc, _)| (m.is_none(), *loc));
            for (m, loc, ptr) in &hits {
                let m = m.as_deref().unwrap_or("");
                println!("{loc:#014x} -> {ptr:#014x} +{:#x}  {m}", addr - ptr);
            }
            let statics = hits.iter().filter(|(m, ..)| m.is_some()).count();
            tracing::info!("{} pointers ({statics} static)", hits.len());
        }
        Cmd::Chain {
            pid,
            start,
            offsets,
            count,
        } => {
            let start = parse_start(&mat::modules(pid)?, &start)?;
            let path = mat::resolve_chain(pid, start, &offsets)?;
            for (i, a) in path.iter().enumerate() {
                println!("{}{a:#014x}", if i == 0 { "" } else { "-> " });
            }
            let addr = *path.last().unwrap();
            println!("{}", floats(&mat::read_mem(pid, addr, count * 4)?));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cands_file_round_trips_exactly() {
        let path = std::env::temp_dir().join(format!("mat-cli-test-{}.txt", std::process::id()));
        let cands = vec![(0x7f00_0000_1234, -12161.199f32), (16, f32::MIN_POSITIVE)];
        save_cands(&path, &cands).unwrap();
        let back = load_cands(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(back, cands);
    }

    #[test]
    fn parses_numbers_and_chain_starts() {
        assert_eq!(parse_num("0x31c").unwrap(), 0x31c);
        assert_eq!(parse_num("796").unwrap(), 796);
        assert!(parse_num("0x").is_err());
        let mods = [Module {
            path: "/x/client.dll".into(),
            base: 0x1000,
            end: 0x9000,
        }];
        assert_eq!(parse_start(&mods, "CLIENT.dll+0x40").unwrap(), 0x1040);
        assert_eq!(parse_start(&mods, "0x5000").unwrap(), 0x5000);
        assert!(parse_start(&mods, "engine.dll+0x40").is_err());
        let cpp = [Module {
            path: "/usr/lib/libstdc++.so.6".into(),
            base: 0x1000,
            end: 0x9000,
        }];
        assert_eq!(parse_start(&cpp, "libstdc++.so.6+0x40").unwrap(), 0x1040);
        assert!(parse_start(&cpp, &format!("libstdc++.so.6+{:#x}", usize::MAX)).is_err());
        assert_eq!(
            module_label(&mods, 0x1040).as_deref(),
            Some("client.dll+0x40")
        );
        assert_eq!(module_label(&mods, 0x9000), None);
    }
}
