//! The functions an ELF links: what its program can reach.
//!
//! The linker keeps only the sections reachable from the entry point,
//! and every function has a section of its own. So in a build that
//! inlines nothing, a function is in the symbol table exactly when the
//! program can call it, by any input.

/// The demangled names of the ELF's function symbols.
pub fn functions(elf: &[u8]) -> Vec<String> {
    let u16_at = |at: usize| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap()) as usize;
    assert_eq!(&elf[..6], b"\x7fELF\x02\x01", "a little-endian ELF64");
    let (sections, entry_size, count) = (u64_at(0x28), u16_at(0x3a), u16_at(0x3c));
    let section = |index: usize| sections + index * entry_size;
    let symtab = (0..count)
        .map(section)
        .find(|&header| u32_at(header + 4) == 2)
        .expect("a symbol table");
    let strtab = section(u32_at(symtab + 0x28));
    let (symbols, size) = (u64_at(symtab + 0x18), u64_at(symtab + 0x20));
    let names = u64_at(strtab + 0x18);
    (0..size / 24)
        .map(|k| symbols + k * 24)
        // STT_FUNC
        .filter(|&symbol| elf[symbol + 4] & 0xf == 2)
        .map(|symbol| {
            let start = names + u32_at(symbol);
            let end = start + elf[start..].iter().position(|&b| b == 0).unwrap();
            let name = std::str::from_utf8(&elf[start..end]).unwrap();
            format!("{:#}", rustc_demangle::demangle(name))
        })
        .collect()
}
