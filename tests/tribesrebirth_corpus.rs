use std::fs::File;
use std::io::{BufRead, BufReader, Read};

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct Reference {
    mangled: String,
}

struct HashingReader<R> {
    inner: R,
    digest: Sha256,
}

impl<R> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            digest: Sha256::new(),
        }
    }

    fn finish(self) -> String {
        format!("{:x}", self.digest.finalize())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.digest.update(&buffer[..count]);
        Ok(count)
    }
}

#[test]
fn every_direct_omf_symbol_round_trips_byte_exactly() {
    let corpus = File::open(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/reference/tribesrebirth/corpus.jsonl.zst"
    ))
    .expect("checked-in compressed direct OMF corpus");
    let decoder = zstd::stream::read::Decoder::new(corpus).expect("zstd corpus");
    let mut corpus = BufReader::new(HashingReader::new(decoder));
    let mut total = 0usize;
    let mut exact = 0usize;
    let mut shortened = 0usize;
    let mut frontend_truncated = 0usize;
    let mut compatible_thunks = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        if corpus.read_line(&mut line).expect("corpus line") == 0 {
            break;
        }
        let reference: Reference = serde_json::from_str(line.trim_end()).expect("JSON");
        let ast = borlandunmangler::parse_bcc32_object_symbol(&reference.mangled).unwrap_or_else(
            |error| {
                borlandunmangler::preserve_bcc32_frontend_truncated(&reference.mangled)
                    .unwrap_or_else(|_| panic!("{}: {error}", reference.mangled))
            },
        );
        let json = serde_json::to_string(&ast).expect("AST JSON");
        let json_round_trip: borlandunmangler::BorlandSymbol =
            serde_json::from_str(&json).expect("AST JSON round trip");
        match borlandunmangler::encode(&json_round_trip) {
            Ok(encoded) => {
                if encoded == reference.mangled {
                    exact += 1;
                } else if reference.mangled.starts_with("@$vc") && reference.mangled.contains('N') {
                    assert_eq!(
                        borlandunmangler::reemit_lossless(&json_round_trip).unwrap(),
                        reference.mangled
                    );
                    compatible_thunks += 1;
                } else {
                    assert_eq!(encoded, reference.mangled);
                }
            }
            Err(error) if error.message == "shortened symbol lost its semantic tail" => {
                assert_eq!(
                    borlandunmangler::reemit_lossless(&json_round_trip).unwrap(),
                    reference.mangled
                );
                shortened += 1;
            }
            Err(error) if error.message == "frontend-truncated symbol lost its semantic tail" => {
                assert_eq!(
                    borlandunmangler::reemit_lossless(&json_round_trip).unwrap(),
                    reference.mangled
                );
                frontend_truncated += 1;
            }
            Err(error) => panic!("{}: {error}", reference.mangled),
        }
        total += 1;
    }
    assert_eq!(
        corpus.into_inner().finish(),
        "c22177d9eecaabc791d98fc30000a4af9f7b15061e140c30ca400f420b63550c"
    );
    assert_eq!(total, 89_159);
    assert_eq!(exact, 89_021);
    assert_eq!(shortened, 53);
    assert_eq!(frontend_truncated, 62);
    assert_eq!(compatible_thunks, 23);
}
