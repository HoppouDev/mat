//! mat: read another process's memory without attaching (no ptrace stop).

use std::fs::File;
use std::io::{IoSliceMut, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use nix::unistd::Pid;
use procfs::process::{MMPermissions, MemoryMap, Process};

/// Bytes read per process_vm_readv call while dumping, so huge regions don't need a huge buffer.
const CHUNK: usize = 1 << 20;

#[derive(Parser)]
#[command(version, about)]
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
}

fn parse_num(s: &str) -> Result<usize, std::num::ParseIntError> {
    match s.strip_prefix("0x") {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => s.parse(),
    }
}

fn readable_maps(pid: i32) -> anyhow::Result<Vec<MemoryMap>> {
    let maps = Process::new(pid)?
        .maps()
        .context("reading /proc/<pid>/maps")?;
    Ok(maps
        .into_iter()
        .filter(|m| m.perms.contains(MMPermissions::READ))
        .collect())
}

fn read_mem(pid: i32, addr: usize, len: usize) -> nix::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = process_vm_readv(
        Pid::from_raw(pid),
        &mut [IoSliceMut::new(&mut buf)],
        &[RemoteIoVec { base: addr, len }],
    )?;
    buf.truncate(n); // short read if the range crosses into unmapped memory
    Ok(buf)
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

/// Copies [start, end) into `out`; returns bytes written. Stops early at the first unreadable byte.
fn dump_region(pid: i32, start: usize, end: usize, out: &mut impl Write) -> anyhow::Result<usize> {
    let mut addr = start;
    while addr < end {
        let len = CHUNK.min(end - addr);
        let buf = match read_mem(pid, addr, len) {
            Ok(buf) => buf,
            Err(e) if addr == start => return Err(e.into()),
            Err(_) => break,
        };
        out.write_all(&buf)?;
        addr += buf.len();
        if buf.len() < len {
            break;
        }
    }
    Ok(addr - start)
}

/// Writes every readable region of `pid` to `out` as records of
/// `start: u64 LE, len: u64 LE, [len bytes]`; returns total region bytes written.
fn dump(pid: i32, out: &mut File) -> anyhow::Result<usize> {
    let mut total = 0;
    for m in readable_maps(pid)? {
        let (start, end) = (m.address.0 as usize, m.address.1 as usize);
        let header = out.stream_position()?;
        out.write_all(&(start as u64).to_le_bytes())?;
        out.write_all(&0u64.to_le_bytes())?; // len, patched once we know how much was readable
        match dump_region(pid, start, end, out) {
            Ok(n) => {
                out.seek(SeekFrom::Start(header + 8))?;
                out.write_all(&(n as u64).to_le_bytes())?;
                out.seek(SeekFrom::End(0))?;
                if n < end - start {
                    tracing::warn!(
                        "{start:#x}-{end:#x} {:?}: short read, {n} of {} bytes",
                        m.pathname,
                        end - start
                    );
                }
                total += n;
            }
            Err(e) => {
                // e.g. [vvar] and guard pages refuse reads; skip them rather than abort the dump
                tracing::warn!("{start:#x}-{end:#x} {:?}: {e}", m.pathname);
                out.seek(SeekFrom::Start(header))?; // drop the header; the next record overwrites it
            }
        }
    }
    let end = out.stream_position()?;
    out.set_len(end)?; // cut a dangling header left by an unreadable last region
    Ok(total)
}

/// Walks the record headers of a dump to find which region `offset` falls in; returns its address.
fn offset_to_addr(dump: &mut (impl Read + Seek), offset: u64) -> anyhow::Result<u64> {
    let mut pos = 0;
    let mut header = [0u8; 16];
    loop {
        dump.seek(SeekFrom::Start(pos))?;
        if let Err(e) = dump.read_exact(&mut header) {
            anyhow::bail!("offset {offset:#x} is past the end of the dump ({e})");
        }
        let start = u64::from_le_bytes(header[..8].try_into().unwrap());
        let len = u64::from_le_bytes(header[8..].try_into().unwrap());
        if offset < pos + 16 {
            anyhow::bail!("offset {offset:#x} is inside the header of region {start:#x}");
        }
        if offset < pos + 16 + len {
            return Ok(start + (offset - pos - 16));
        }
        pos += 16 + len;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().compact().without_time().init();

    match Cli::parse().cmd {
        Cmd::Maps { pid } => {
            for m in readable_maps(pid)? {
                let (start, end) = m.address;
                println!(
                    "{start:#014x}-{end:#014x} {:>8} {:?}",
                    end - start,
                    m.pathname
                );
            }
        }
        Cmd::Read { pid, addr, len } => hexdump(addr, &read_mem(pid, addr, len)?),
        Cmd::Dump { pid, out } => {
            let mut file =
                File::create(&out).with_context(|| format!("creating {}", out.display()))?;
            let total = dump(pid, &mut file)?;
            tracing::info!("dumped {total} bytes to {}", out.display());
        }
        Cmd::Offset { file, offset } => {
            let mut f = File::open(&file).with_context(|| format!("opening {}", file.display()))?;
            println!("{:#x}", offset_to_addr(&mut f, offset as u64)?);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static MARKER: [u8; 16] = *b"mat-dump-marker!";

    #[test]
    fn dump_round_trips_own_memory() {
        let path = std::env::temp_dir().join(format!("mat-test-{}.bin", std::process::id()));
        let mut file = File::create(&path).unwrap();
        let total = dump(std::process::id() as i32, &mut file).unwrap();
        drop(file);
        let data = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let want = MARKER.as_ptr() as usize;
        let (mut pos, mut sum, mut found) = (0, 0, false);
        while pos < data.len() {
            let start = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
            let body = &data[pos + 16..pos + 16 + len];
            if (start..start + len).contains(&want) {
                assert_eq!(&body[want - start..want - start + 16], &MARKER);
                let file_offset = (pos + 16 + want - start) as u64;
                let mut cur = std::io::Cursor::new(&data);
                assert_eq!(offset_to_addr(&mut cur, file_offset).unwrap(), want as u64);
                assert!(offset_to_addr(&mut cur, pos as u64).is_err()); // header byte
                found = true;
            }
            sum += len;
            pos += 16 + len;
        }
        assert_eq!(pos, data.len());
        let mut cur = std::io::Cursor::new(&data);
        assert!(offset_to_addr(&mut cur, data.len() as u64).is_err()); // past end
        assert_eq!(sum, total);
        assert!(found);
    }
}
