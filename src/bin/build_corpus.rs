use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use borlandunmangler::extract_omf_symbols;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize)]
struct Source {
    file: String,
    record_offset: usize,
    record_type: u8,
}

#[derive(Serialize)]
struct Reference<'a> {
    mangled: &'a str,
    sources: &'a [Source],
}

#[derive(Serialize)]
struct Inventory {
    total_files: usize,
    unique_files: usize,
    files: Vec<InventoryFile>,
}

#[derive(Serialize)]
struct InventoryFile {
    path: String,
    sha256: String,
    size: u64,
    duplicate_of: Option<String>,
    symbol_records: usize,
    status: String,
    error: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err("usage: build_corpus ROOT OUTPUT_DIR".into());
    }
    let root = PathBuf::from(&args[1]).canonicalize()?;
    let output = PathBuf::from(&args[2]);
    fs::create_dir_all(&output)?;

    let mut paths = Vec::new();
    collect_inputs(&root, &mut paths)?;
    paths.sort();
    let mut first_by_hash = BTreeMap::<String, String>::new();
    let mut unique_hashes = BTreeSet::new();
    let mut references = BTreeMap::<String, Vec<Source>>::new();
    let mut files = Vec::new();

    for path in paths {
        let relative = path
            .strip_prefix(&root)?
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path)?;
        let sha256 = hash_bytes(&bytes);
        let duplicate_of = first_by_hash.get(&sha256).cloned();
        first_by_hash
            .entry(sha256.clone())
            .or_insert_with(|| relative.clone());
        unique_hashes.insert(sha256.clone());
        match extract_omf_symbols(&bytes) {
            Ok(symbols) => {
                for symbol in &symbols {
                    if symbol.name.starts_with('@') {
                        references
                            .entry(symbol.name.clone())
                            .or_default()
                            .push(Source {
                                file: relative.clone(),
                                record_offset: symbol.record_offset,
                                record_type: symbol.record_type,
                            });
                    }
                }
                files.push(InventoryFile {
                    path: relative,
                    sha256,
                    size: bytes.len() as u64,
                    duplicate_of,
                    symbol_records: symbols.len(),
                    status: "ok".to_owned(),
                    error: None,
                });
            }
            Err(error) => files.push(InventoryFile {
                path: relative,
                sha256,
                size: bytes.len() as u64,
                duplicate_of,
                symbol_records: 0,
                status: "omf_error".to_owned(),
                error: Some(error.to_string()),
            }),
        }
    }

    serde_json::to_writer_pretty(
        File::create(output.join("inventory.json"))?,
        &Inventory {
            total_files: files.len(),
            unique_files: unique_hashes.len(),
            files,
        },
    )?;
    let mut corpus =
        zstd::stream::write::Encoder::new(File::create(output.join("corpus.jsonl.zst"))?, 19)?;
    corpus.include_checksum(true)?;
    for (mangled, sources) in &references {
        serde_json::to_writer(&mut corpus, &Reference { mangled, sources })?;
        corpus.write_all(b"\n")?;
    }
    corpus.finish()?;
    println!("symbols={}", references.len());
    Ok(())
}

fn collect_inputs(directory: &Path, output: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_none_or(|name| name != ".git") {
                collect_inputs(&path, output)?;
            }
        } else if path.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("obj") || extension.eq_ignore_ascii_case("lib")
        }) {
            output.push(path);
        }
    }
    Ok(())
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}
