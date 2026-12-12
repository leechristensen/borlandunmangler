//! Structured parser and lossless encoder for the Borland C++ decorated-name format.
//!
//! Reverse-engineered behavior is traced to the fresh Ghidra evidence in
//! `evidence/manifest.json` and `evidence/functions/`.

mod ast;
mod c;
#[cfg(feature = "c-declarator")]
mod c_declarator;
mod encode;
mod error;
mod linker;
mod omf;
mod parser;
mod render;

pub use ast::*;
pub use c::{
    CDeclarator, ClassifiedScopeComponent, FunctionSummary, ImplicitThis, ReturnTypeSummary,
    ScopeClassification, ScopeEvidence,
};
pub use encode::{
    EncodeError, EncoderTarget, encode_semantic_for_target, reemit_lossless, shorten_bcc32,
    shorten_bcc32_bytes,
};
pub use error::{ParseError, ParseErrorKind};
pub use linker::{
    LinkerCompilerOptions, LinkerEmissionFormat, LinkerIdentifierKind, LinkerScopeState,
    LinkerSymbolContext, emit_bcc32_linker_name,
};
pub use omf::{OmfError, OmfSymbol, extract_omf_symbols};

/// All user-facing representations derived from one parsed symbol.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct DemangledOutput {
    pub schema_version: u32,
    pub ast: BorlandSymbol,
    pub rendered: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<FunctionSummary>,
    /// Always absent when the crate is built without the `c-declarator` feature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_declarator: Option<CDeclarator>,
    /// ilink32 MAP-file spelling; present only for `--ilink-map` output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ilink_map_rendered: Option<String>,
}

/// Parses a decorated name into a semantic AST.
///
/// Proof: TDUMP `0x00417d04`, with type/scope helpers `0x004170cc` and
/// `0x00416c60`.
///
/// # Errors
///
/// Returns [`ParseError`] for malformed, truncated, non-ASCII, or excessively
/// nested decorated names. Undecorated names are preserved without error.
pub fn parse(symbol: &str) -> Result<BorlandSymbol, ParseError> {
    parser::parse(symbol)
}

/// Parses a symbol known to have been extracted directly from a BCC32 object.
///
/// This provenance-bearing entry point upgrades final-shortening provenance,
/// but does not infer frontend truncation from an invalid 251-byte prefix.
///
/// # Errors
///
/// Returns [`ParseError`] for malformed object symbols.
pub fn parse_bcc32_object_symbol(symbol: &str) -> Result<BorlandSymbol, ParseError> {
    match parser::parse(symbol) {
        Ok(BorlandSymbol::CompilerShortened {
            retained_prefix,
            digest,
            ..
        }) => Ok(BorlandSymbol::CompilerShortened {
            retained_prefix,
            digest,
            provenance: ShortenedNameProvenance::Bcc32Object,
        }),
        result => result,
    }
}

/// Preserves a spelling whose frontend-truncation provenance was established
/// independently of its bytes, for example by compiler build records.
///
/// This is deliberately separate from [`parse_bcc32_object_symbol`]: an object
/// container alone cannot prove that an arbitrary invalid 251-byte `@%T...`
/// prefix was emitted by BCC32's frontend.
///
/// # Errors
///
/// Returns [`ParseError`] unless the asserted transport spelling is ASCII,
/// exactly 251 bytes, and has the observed template-name prefix.
pub fn preserve_bcc32_frontend_truncated(symbol: &str) -> Result<BorlandSymbol, ParseError> {
    if symbol.is_ascii() && symbol.len() == 251 && symbol.starts_with("@%T") {
        Ok(BorlandSymbol::FrontendTruncated {
            retained_spelling: symbol.to_owned(),
            provenance: FrontendTruncationProvenance::Bcc32Object,
        })
    } else {
        Err(ParseError {
            offset: 0,
            kind: ParseErrorKind::InvalidProvenanceAssertion,
        })
    }
}

/// Renders the semantic AST using TDUMP's canonical spelling.
///
/// Proof: TDUMP `0x00417d04`, `0x004170cc`, and `0x00417a78`.
#[must_use]
pub fn render(symbol: &BorlandSymbol) -> String {
    render::render_symbol(symbol)
}

/// Produces the name-aware C declarator without inventing a return type.
///
/// Needs the `c-declarator` feature (on by default): the identifier carries a
/// SHA-256 digest of the symbol.
#[cfg(feature = "c-declarator")]
#[must_use]
pub fn c_declarator(symbol: &BorlandSymbol) -> Option<CDeclarator> {
    c_declarator::c_declarator(symbol)
}

/// Builds the structured CLI/API result without retaining the input spelling.
#[must_use]
pub fn structured_output(symbol: &BorlandSymbol) -> DemangledOutput {
    DemangledOutput {
        schema_version: 19,
        ast: symbol.clone(),
        rendered: render(symbol),
        function: function_summary(symbol),
        #[cfg(feature = "c-declarator")]
        c_declarator: c_declarator(symbol),
        #[cfg(not(feature = "c-declarator"))]
        c_declarator: None,
        ilink_map_rendered: None,
    }
}

/// Renders `symbol` the way ilink32's MAP-file demangler spells it.
///
/// ilink32 (and tlink32) skip the mangled byte that follows a length-prefixed
/// type name containing `@`, then carry on, so `...Net@PacketStreamp9BitStream`
/// reads `...Net::PacketStream*,BitStream` and a trailing `i` vanishes. The map
/// also omits the leading `::` of a global-namespace template scope.
///
/// # Errors
///
/// Returns [`ParseError`] when the name does not parse under that reading.
pub fn render_ilink_map(symbol: &str) -> Result<String, ParseError> {
    let rendered = render::render_symbol_ilink_map(&parser::parse_ilink_map(symbol)?);
    Ok(match rendered.strip_prefix("::") {
        Some(rest) => rest.to_owned(),
        None => rendered,
    })
}

/// Returns explicit function identity and arity fields when applicable.
///
/// Scope components are intentionally not labeled as classes or namespaces:
/// that distinction is not carried by the mangled name itself.
#[must_use]
pub fn function_summary(symbol: &BorlandSymbol) -> Option<FunctionSummary> {
    c::function_summary(symbol)
}

/// Encodes a symbol from semantic AST fields only.
///
/// # Errors
///
/// Returns [`EncodeError`] for shortened or not-yet-recovered forms.
pub fn encode(symbol: &BorlandSymbol) -> Result<String, EncodeError> {
    encode::encode_semantic(symbol)
}

/// Encodes a symbol for an explicitly selected Borland compiler target.
///
/// # Errors
///
/// Returns [`EncodeError`] when the selected target does not emit a represented
/// calling convention or when the AST contains an irreversible construct.
pub fn encode_for_target(
    symbol: &BorlandSymbol,
    target: EncoderTarget,
) -> Result<String, EncodeError> {
    encode::encode_semantic_for_target(symbol, target)
}

impl std::fmt::Display for BorlandSymbol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&render(self))
    }
}
