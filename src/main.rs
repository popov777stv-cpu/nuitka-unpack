use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
struct PeSection {
    name: String,
    va: u32,
    vsz: u32,
    raw_ptr: u32,
    raw_size: u32,
}

#[derive(Debug)]
struct PeInfo {
    is_64: bool,
    image_base: u64,
    sections: Vec<PeSection>,
    pe_end: u64,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

fn parse_pe(file: &mut File) -> Result<PeInfo, String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos).map_err(|e| e.to_string())?;
    if &dos[0..2] != b"MZ" {
        return Err("Not a PE file (missing MZ)".into());
    }
    let pe_off = read_u32_le(&dos, 0x3c) as u64;
    file.seek(SeekFrom::Start(pe_off)).map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 24];
    file.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if &hdr[0..4] != b"PE\0\0" {
        return Err("Invalid PE signature".into());
    }
    let num_sec = read_u16_le(&hdr, 6) as usize;
    let opt_sz = read_u16_le(&hdr, 20) as usize;

    let mut opt = vec![0u8; opt_sz];
    file.read_exact(&mut opt).map_err(|e| e.to_string())?;
    let magic = read_u16_le(&opt, 0);
    let is_64 = magic == 0x20b;
    let image_base = if is_64 {
        read_u64_le(&opt, 24)
    } else {
        read_u32_le(&opt, 28) as u64
    };

    let mut sections = Vec::with_capacity(num_sec);
    let mut pe_end = 0u64;
    for _ in 0..num_sec {
        let mut s = [0u8; 40];
        file.read_exact(&mut s).map_err(|e| e.to_string())?;
        let name_end = s[0..8].iter().position(|&c| c == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&s[0..name_end]).to_string();
        let vsz = read_u32_le(&s, 8);
        let va = read_u32_le(&s, 12);
        let raw_size = read_u32_le(&s, 16);
        let raw_ptr = read_u32_le(&s, 20);
        let end = raw_ptr as u64 + raw_size as u64;
        if end > pe_end {
            pe_end = end;
        }
        sections.push(PeSection {
            name,
            va,
            vsz,
            raw_ptr,
            raw_size,
        });
    }

    Ok(PeInfo {
        is_64,
        image_base,
        sections,
        pe_end,
    })
}

fn find_kax_in_region(file: &mut File, start: u64, len: u64) -> Option<(u64, u8)> {
    let scan_len = len.min(64 * 1024);
    let mut buf = vec![0u8; scan_len as usize];
    file.seek(SeekFrom::Start(start)).ok()?;
    let n = file.read(&mut buf).ok()?;
    for i in 0..n.saturating_sub(4) {
        if buf[i] == b'K' && buf[i + 1] == b'A' && (buf[i + 2] == b'X' || buf[i + 2] == b'Y') {
            // Validate next bytes look like UTF-16LE filename (ascii char + \0)
            if i + 5 < n && buf[i + 3] >= 0x20 && buf[i + 3] < 0x7f && buf[i + 4] == 0 {
                return Some((start + i as u64, buf[i + 2]));
            }
        }
    }
    None
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in raw.replace('\\', "/").split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        out.push(comp);
    }
    out
}

fn extract_kax_stream(file: &mut File, stream_start: u64, limit: u64, out_dir: &Path) -> Result<Vec<(String, u64)>, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(stream_start)).map_err(|e| e.to_string())?;
    let mut pos = stream_start;
    let mut extracted = Vec::new();
    let mut copy_buf = vec![0u8; 1024 * 1024];

    loop {
        if pos >= limit {
            break;
        }
        // Read UTF-16LE null-terminated filename
        let mut name_units: Vec<u16> = Vec::new();
        loop {
            let mut u = [0u8; 2];
            if file.read_exact(&mut u).is_err() {
                return Ok(extracted);
            }
            pos += 2;
            let val = u16::from_le_bytes(u);
            if val == 0 {
                break;
            }
            name_units.push(val);
            if name_units.len() > 512 {
                return Ok(extracted);
            }
        }

        if name_units.is_empty() {
            break;
        }

        let name = String::from_utf16_lossy(&name_units);
        let mut sz_buf = [0u8; 8];
        file.read_exact(&mut sz_buf).map_err(|e| e.to_string())?;
        pos += 8;
        let size = u64::from_le_bytes(sz_buf);
        if size > limit.saturating_sub(pos) {
            return Err(format!("Entry '{}' size {} exceeds container bounds", name, size));
        }

        let rel = sanitize_rel_path(&name);
        let target = out_dir.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let out_f = File::create(&target).map_err(|e| e.to_string())?;
        let mut writer = BufWriter::new(out_f);
        let mut rem = size;
        while rem > 0 {
            let chunk = rem.min(copy_buf.len() as u64) as usize;
            file.read_exact(&mut copy_buf[..chunk]).map_err(|e| e.to_string())?;
            writer.write_all(&copy_buf[..chunk]).map_err(|e| e.to_string())?;
            rem -= chunk as u64;
            pos += chunk as u64;
        }
        writer.flush().map_err(|e| e.to_string())?;
        extracted.push((name, size));
    }

    Ok(extracted)
}

fn scan_nuitka_binary(bin_path: &Path, out_dir: &Path) -> Result<(), String> {
    let mut f = File::open(bin_path).map_err(|e| e.to_string())?;
    let pe = parse_pe(&mut f)?;
    let rdata = pe
        .sections
        .iter()
        .find(|s| s.name == ".rdata")
        .ok_or_else(|| "No .rdata section found".to_string())?;

    let mut data = vec![0u8; rdata.raw_size as usize];
    f.seek(SeekFrom::Start(rdata.raw_ptr as u64))
        .map_err(|e| e.to_string())?;
    f.read_exact(&mut data).map_err(|e| e.to_string())?;

    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;

    // Dump .rdata raw for Python deep parser
    let rdata_dump = out_dir.join("rdata.bin");
    fs::write(&rdata_dump, &data).map_err(|e| e.to_string())?;

    // Fast scan for Nuitka markers & interesting ASCII strings
    let mut strings_out = BufWriter::new(File::create(out_dir.join("strings_nuitka.txt")).map_err(|e| e.to_string())?);
    let mut i = 0usize;
    let mut str_count = 0usize;
    let mut pkg_count = 0usize;
    let mut marshal_offsets: Vec<usize> = Vec::new();

    while i < data.len() {
        // Detect Python marshal code object header or __main__ tuple markers
        if i + 16 < data.len() && data[i] == 0xda && data[i + 1] == 0x08 && &data[i + 2..i + 10] == b"__main__" {
            marshal_offsets.push(i);
        }

        // Extract printable null-terminated ASCII strings >= 6 chars
        if data[i] >= 0x20 && data[i] < 0x7f {
            let start = i;
            while i < data.len() && data[i] >= 0x20 && data[i] < 0x7f {
                i += 1;
            }
            if i < data.len() && data[i] == 0 && i - start >= 6 {
                let s = String::from_utf8_lossy(&data[start..i]);
                if s.contains("NUITKA") || s.contains("modulecode_") || s.contains("http") || s.contains(".py") || s.contains("streaker") {
                    let _ = writeln!(strings_out, "0x{:08x}\t{}", rdata.va as usize + start, s);
                    str_count += 1;
                }
                if s.starts_with("NUITKA_PACKAGE_") {
                    pkg_count += 1;
                }
            }
        }
        i += 1;
    }
    let _ = strings_out.flush();

    let meta = format!(
        "{{\n  \"binary\": \"{}\",\n  \"is_64\": {},\n  \"image_base\": \"0x{:x}\",\n  \"rdata_va\": \"0x{:x}\",\n  \"rdata_raw\": \"0x{:x}\",\n  \"rdata_size\": {},\n  \"nuitka_package_markers\": {},\n  \"filtered_strings\": {},\n  \"marshal_main_hits\": {:?}\n}}\n",
        bin_path.display().to_string().replace('\\', "\\\\"),
        pe.is_64,
        pe.image_base,
        rdata.va,
        rdata.raw_ptr,
        rdata.raw_size,
        pkg_count,
        str_count,
        marshal_offsets
    );
    fs::write(out_dir.join("scan_meta.json"), meta).map_err(|e| e.to_string())?;
    println!(
        "[rust] scanned {} -> rdata={} bytes, nuitka_pkgs={}, filtered_strings={}, marshal_hits={}",
        bin_path.display(),
        rdata.raw_size,
        pkg_count,
        str_count,
        marshal_offsets.len()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: nuitka_unpack <input.exe> <out_dir>");
        std::process::exit(1);
    }

    let input_path = Path::new(&args[1]);
    let out_dir = Path::new(&args[2]);

    let mut file = File::open(input_path).expect("failed to open input");
    let file_len = file.metadata().expect("stat failed").len();
    let pe = parse_pe(&mut file).expect("PE parse failed");

    println!(
        "[rust] PE64={} sections={} pe_end=0x{:x} file_len=0x{:x}",
        pe.is_64,
        pe.sections.len(),
        pe.pe_end,
        file_len
    );

    // Search .rdata, .rsrc, or overlay for Nuitka Onefile KAX/KAY
    let mut found: Option<(u64, u8, u64)> = None;
    for sec in &pe.sections {
        if sec.name == ".rdata" || sec.name == ".rsrc" {
            if let Some((off, kind)) = find_kax_in_region(&mut file, sec.raw_ptr as u64, sec.raw_size as u64) {
                found = Some((off, kind, sec.raw_ptr as u64 + sec.raw_size as u64));
                break;
            }
        }
    }
    if found.is_none() && file_len > pe.pe_end {
        if let Some((off, kind)) = find_kax_in_region(&mut file, pe.pe_end, file_len - pe.pe_end) {
            found = Some((off, kind, file_len));
        }
    }

    let unpacked_dir = out_dir.join("unpacked");
    if let Some((off, kind, limit)) = found {
        println!("[rust] found Nuitka onefile KA{} at 0x{:x}", kind as char, off);
        if kind == b'X' {
            let entries = extract_kax_stream(&mut file, off + 3, limit, &unpacked_dir).expect("KAX extract failed");
            println!("[rust] extracted {} files into {}", entries.len(), unpacked_dir.display());
            for (name, sz) in entries.iter().take(15) {
                println!("  - {} ({} bytes)", name, sz);
            }
            if entries.len() > 15 {
                println!("  ... and {} more", entries.len() - 15);
            }

            // Pick the largest DLL or EXE (main compiled module) to scan
            if let Some((main_name, _)) = entries
                .iter()
                .filter(|(n, _)| {
                    let l = n.to_ascii_lowercase();
                    l.ends_with(".dll") || l.ends_with(".exe")
                })
                .max_by_key(|(_, sz)| *sz)
            {
                let main_bin = unpacked_dir.join(sanitize_rel_path(main_name));
                scan_nuitka_binary(&main_bin, &out_dir.join("analysis")).expect("scan failed");
            }
        } else {
            // KAY (zstd): dump raw compressed stream for Python zstandard fallback
            fs::create_dir_all(out_dir).expect("mkdir");
            let mut buf = vec![0u8; (limit - (off + 3)) as usize];
            file.seek(SeekFrom::Start(off + 3)).expect("seek");
            file.read_exact(&mut buf).expect("read");
            fs::write(out_dir.join("payload.kay.zst"), &buf).expect("write");
            println!("[rust] dumped KAY compressed payload to payload.kay.zst");
        }
    } else {
        println!("[rust] no onefile KAX/KAY container; scanning input directly as standalone Nuitka PE");
        scan_nuitka_binary(input_path, &out_dir.join("analysis")).expect("scan failed");
    }
}
