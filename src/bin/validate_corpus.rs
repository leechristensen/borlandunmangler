use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Reference {
    mangled: String,
}

#[derive(Serialize)]
struct Validation {
    total: usize,
    parsed: usize,
    byte_exact_round_trips: usize,
    parse_errors: Vec<String>,
    encoding_failures: Vec<EncodingFailure>,
}

#[derive(Serialize)]
struct EncodingFailure {
    mangled: String,
    actual: Option<String>,
    error: Option<String>,
}

fn corpus_reader(path: &Path) -> Result<Box<dyn BufRead>, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    if path.extension().is_some_and(|extension| extension == "zst") {
        let decoder = zstd::stream::read::Decoder::new(file)?;
        Ok(Box::new(BufReader::new(decoder)))
    } else {
        Ok(Box::new(BufReader::new(file)))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err("usage: validate_corpus CORPUS.jsonl[.zst] VALIDATION.json".into());
    }
    let mut total = 0;
    let mut parsed = 0;
    let mut byte_exact_round_trips = 0;
    let mut parse_errors = Vec::new();
    let mut encoding_failures = Vec::new();
    for line in corpus_reader(Path::new(&args[1]))?.lines() {
        let reference: Reference = serde_json::from_str(&line?)?;
        total += 1;
        let parsed_symbol = borlandunmangler::parse_bcc32_object_symbol(&reference.mangled)
            .or_else(|original_error| {
                borlandunmangler::preserve_bcc32_frontend_truncated(&reference.mangled)
                    .map_err(|_| original_error)
            });
        match parsed_symbol {
            Ok(ast) => {
                parsed += 1;
                match borlandunmangler::encode(&ast) {
                    Ok(actual) if actual == reference.mangled => byte_exact_round_trips += 1,
                    Ok(actual) => encoding_failures.push(EncodingFailure {
                        mangled: reference.mangled,
                        actual: Some(actual),
                        error: None,
                    }),
                    Err(error) => encoding_failures.push(EncodingFailure {
                        mangled: reference.mangled,
                        actual: None,
                        error: Some(error.to_string()),
                    }),
                }
            }
            Err(error) => parse_errors.push(format!("{}: {error}", reference.mangled)),
        }
    }
    let validation = Validation {
        total,
        parsed,
        byte_exact_round_trips,
        parse_errors,
        encoding_failures,
    };
    serde_json::to_writer_pretty(File::create(&args[2])?, &validation)?;
    println!("total={total} parsed={parsed} byte_exact={byte_exact_round_trips}");
    let only_expected_non_exact_encodings = validation.encoding_failures.iter().all(|failure| {
        let explicitly_irreversible = failure.actual.is_none()
            && matches!(
                failure.error.as_deref(),
                Some(
                    "shortened symbol lost its semantic tail"
                        | "frontend-truncated symbol lost its semantic tail"
                )
            );
        let compatible_virtual_thunk = failure.actual.is_some()
            && failure.error.is_none()
            && failure.mangled.starts_with("@$vc")
            && failure.mangled.contains('N');
        explicitly_irreversible || compatible_virtual_thunk
    });
    if parsed == total
        && byte_exact_round_trips + validation.encoding_failures.len() == total
        && only_expected_non_exact_encodings
    {
        Ok(())
    } else {
        Err("direct BCC32 corpus validation failed".into())
    }
}
