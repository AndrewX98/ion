use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct ElfInfo {
    pub needed: Vec<String>,
    pub glibc_versions: Vec<String>,
    /// True for runnable binaries (ET_EXEC or PIE with PT_INTERP), false for
    /// shared libraries and loadable plugins.
    pub is_exec: bool,
}

fn read_at(file: &File, off: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = file.read_at(&mut buf[done..], off + done as u64)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    buf.truncate(done);
    Ok(buf)
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn cstr(data: &[u8], off: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let end = data[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .unwrap_or(data.len());
    Some(String::from_utf8_lossy(&data[off..end]).into_owned())
}

/// Returns None when the file is not an ELF64 little-endian binary.
pub fn parse_elf(path: &Path) -> Option<ElfInfo> {
    let file = File::open(path).ok()?;
    let hdr = read_at(&file, 0, 64).ok()?;
    if hdr.len() < 64 || &hdr[0..4] != b"\x7fELF" {
        return None;
    }
    if hdr[4] != 2 || hdr[5] != 1 {
        return None; // not 64-bit little endian
    }
    let e_type = u16le(&hdr, 16)?;
    let mut is_exec = e_type == 2;
    if e_type == 3 {
        // ET_DYN is either a PIE executable (has PT_INTERP) or a shared library.
        let phoff = u64le(&hdr, 0x20)?;
        let phentsize = u16le(&hdr, 0x36)? as usize;
        let phnum = u16le(&hdr, 0x38)? as usize;
        if phoff != 0 && phentsize >= 4 && phnum > 0 && phnum < 4096 {
            if let Ok(ph) = read_at(&file, phoff, phnum.saturating_mul(phentsize)) {
                for i in 0..phnum {
                    if let Some(b) = ph.get(i * phentsize..) {
                        if u32le(b, 0) == Some(3) {
                            is_exec = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    let mut info = ElfInfo {
        is_exec,
        ..ElfInfo::default()
    };
    let shoff = u64le(&hdr, 0x28)?;
    let shentsize = u16le(&hdr, 0x3a)? as usize;
    let shnum = u16le(&hdr, 0x3c)? as usize;
    if shoff == 0 || shentsize < 64 || shnum == 0 {
        return Some(info);
    }
    if shnum > 100_000 {
        return Some(info);
    }
    let shbytes = read_at(&file, shoff, shnum.saturating_mul(shentsize)).ok()?;
    let mut sections: Vec<(u32, u64, u64, u32)> = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let b = shbytes.get(i * shentsize..)?;
        let sh_type = u32le(b, 4)?;
        let sh_offset = u64le(b, 24)?;
        let sh_size = u64le(b, 32)?;
        let sh_link = u32le(b, 40)?;
        sections.push((sh_type, sh_offset, sh_size, sh_link));
    }
    let section_data = |idx: usize, file: &File| -> Option<Vec<u8>> {
        let (_, off, size, _) = *sections.get(idx)?;
        if size == 0 || size > 128 * 1024 * 1024 {
            return None;
        }
        read_at(file, off, size as usize).ok()
    };
    // DT_NEEDED from SHT_DYNAMIC (6)
    for idx in 0..sections.len() {
        let (ty, _, _, link) = sections[idx];
        if ty == 6 {
            let dyn_data = match section_data(idx, &file) {
                Some(d) => d,
                None => continue,
            };
            let strtab = section_data(link as usize, &file).unwrap_or_default();
            let mut off = 0;
            while off + 16 <= dyn_data.len() {
                let tag = u64le(&dyn_data, off)? as i64;
                let val = u64le(&dyn_data, off + 8)?;
                if tag == 0 {
                    break;
                }
                if tag == 1 {
                    if let Some(name) = cstr(&strtab, val as usize) {
                        info.needed.push(name);
                    }
                }
                off += 16;
            }
        }
    }

    // SHT_GNU_verneed = 0x6ffffffe
    for idx in 0..sections.len() {
        let (ty, _, _, link) = sections[idx];
        if ty != 0x6ffffffe {
            continue;
        }
        let data = match section_data(idx, &file) {
            Some(d) => d,
            None => continue,
        };
        let strtab = section_data(link as usize, &file).unwrap_or_default();
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let vn_cnt = u16le(&data, off + 2)? as usize;
            let vn_aux = u32le(&data, off + 8)? as usize;
            let vn_next = u32le(&data, off + 12)? as usize;
            let mut aux = off + vn_aux;
            for _ in 0..vn_cnt {
                if aux + 16 > data.len() {
                    break;
                }
                let vna_name = u32le(&data, aux + 8)? as usize;
                let vna_next = u32le(&data, aux + 12)? as usize;
                if let Some(name) = cstr(&strtab, vna_name) {
                    if let Some(ver) = name.strip_prefix("GLIBC_") {
                        if ver
                            .chars()
                            .next()
                            .map(|c| c.is_ascii_digit())
                            .unwrap_or(false)
                        {
                            info.glibc_versions.push(ver.to_string());
                        }
                    }
                }
                if vna_next == 0 {
                    break;
                }
                aux += vna_next;
            }
            if vn_next == 0 {
                break;
            }
            off += vn_next;
        }
    }

    info.needed.sort();
    info.needed.dedup();
    info.glibc_versions.sort();
    info.glibc_versions.dedup();
    Some(info)
}

pub fn version_key(v: &str) -> Vec<u64> {
    v.split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

pub fn version_gt(a: &str, b: &str) -> bool {
    let mut ka = version_key(a);
    let mut kb = version_key(b);
    let n = ka.len().max(kb.len());
    ka.resize(n, 0);
    kb.resize(n, 0);
    ka > kb
}

/// Rewrite absolute `DT_NEEDED` strings (e.g. `/usr/lib/libmujs.so`) to their
/// basename when that basename is available in the package closure. This lets
/// the dynamic linker find the closure copy via LD_LIBRARY_PATH instead of a
/// hard-coded host path. Returns the original absolute names that were changed.
pub fn rewrite_absolute_needed(data: &mut [u8], available: &HashSet<String>) -> Vec<String> {
    const SHT_DYNAMIC: u32 = 6;
    let mut changed = Vec::new();
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
        return changed;
    }
    let Some(shoff) = u64le(data, 0x28) else {
        return changed;
    };
    let Some(shentsize) = u16le(data, 0x3a) else {
        return changed;
    };
    let Some(shnum) = u16le(data, 0x3c) else {
        return changed;
    };
    let shentsize = shentsize as usize;
    let shnum = shnum as usize;
    if shoff == 0 || shentsize < 64 || shnum == 0 || shnum > 100_000 {
        return changed;
    }
    let mut sections: Vec<(u32, u64, u64, u32)> = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let Some(base) = (shoff as usize).checked_add(i * shentsize) else {
            return changed;
        };
        if base + 64 > data.len() {
            return changed;
        }
        let b = &data[base..];
        let Some(ty) = u32le(b, 4) else { return changed };
        let Some(off) = u64le(b, 24) else { return changed };
        let Some(size) = u64le(b, 32) else { return changed };
        let Some(link) = u32le(b, 40) else { return changed };
        sections.push((ty, off, size, link));
    }
    for &(ty, off, size, link) in &sections {
        if ty != SHT_DYNAMIC {
            continue;
        }
        let Some(&(_, str_off, _, _)) = sections.get(link as usize) else {
            continue;
        };
        let dyn_start = off as usize;
        let dyn_len = size as usize;
        if dyn_start.checked_add(dyn_len).map(|e| e > data.len()).unwrap_or(true) {
            continue;
        }
        let mut pos = 0usize;
        while pos + 16 <= dyn_len {
            let entry = &data[dyn_start + pos..dyn_start + pos + 16];
            let Some(tag) = u64le(entry, 0) else { break };
            let Some(val) = u64le(entry, 8) else { break };
            if tag as i64 == 0 {
                break;
            }
            if tag == 1 {
                let Some(name_off) = (str_off as usize).checked_add(val as usize) else {
                    pos += 16;
                    continue;
                };
                if name_off < data.len() {
                    let end = data[name_off..]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|p| name_off + p)
                        .unwrap_or(data.len());
                    let name = String::from_utf8_lossy(&data[name_off..end]).into_owned();
                    if name.starts_with('/') {
                        if let Some(base) = Path::new(&name)
                            .file_name()
                            .and_then(|s| s.to_str())
                        {
                            let bytes = base.as_bytes();
                            if available.contains(base)
                                && name_off + bytes.len() < data.len()
                                && end - name_off >= bytes.len()
                            {
                                data[name_off..name_off + bytes.len()].copy_from_slice(bytes);
                                data[name_off + bytes.len()] = 0;
                                changed.push(name);
                            }
                        }
                    }
                }
            }
            pos += 16;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn tiny_elf_with_needed(needed: &str) -> Vec<u8> {
        let mut data = vec![0u8; 0x180];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        put_u64(&mut data, 0x28, 0x40); // e_shoff
        put_u16(&mut data, 0x3a, 64); // e_shentsize
        put_u16(&mut data, 0x3c, 3); // e_shnum

        // section 1: SHT_STRTAB at 0x140
        put_u32(&mut data, 0x80 + 4, 3);
        put_u64(&mut data, 0x80 + 24, 0x140);
        put_u64(&mut data, 0x80 + 32, 0x30);

        // section 2: SHT_DYNAMIC at 0x100, linked to section 1
        put_u32(&mut data, 0xC0 + 4, 6);
        put_u64(&mut data, 0xC0 + 24, 0x100);
        put_u64(&mut data, 0xC0 + 32, 32);
        put_u32(&mut data, 0xC0 + 40, 1);

        // DT_NEEDED offset 0, then DT_NULL
        put_u64(&mut data, 0x100, 1);
        put_u64(&mut data, 0x108, 0);

        let s = needed.as_bytes();
        data[0x140..0x140 + s.len()].copy_from_slice(s);
        data[0x140 + s.len()] = 0;
        data
    }

    #[test]
    fn rewrites_absolute_needed_to_basename() {
        let mut data = tiny_elf_with_needed("/usr/lib/libmujs.so");
        let available: HashSet<String> = ["libmujs.so".to_string()].into_iter().collect();
        let changed = rewrite_absolute_needed(&mut data, &available);
        assert_eq!(changed, vec!["/usr/lib/libmujs.so".to_string()]);
        assert_eq!(&data[0x140..0x140 + 10], b"libmujs.so");
        assert_eq!(data[0x140 + 10], 0);
    }

    #[test]
    fn leaves_absolute_needed_absent_from_closure() {
        let mut data = tiny_elf_with_needed("/usr/lib/libmujs.so");
        let available: HashSet<String> = ["libother.so".to_string()].into_iter().collect();
        let changed = rewrite_absolute_needed(&mut data, &available);
        assert!(changed.is_empty());
        assert_eq!(&data[0x140..0x140 + 19], b"/usr/lib/libmujs.so");
    }
}
