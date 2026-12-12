use std::collections::HashSet;
use std::fmt;

use crate::{
    BorlandSymbol, CallingConvention, ClosureFlavor, CvQualifiers, DecoratedSymbol,
    ExceptionHelperTag, FunctionSignature, IndirectionFamily, Operator, PrimitiveType,
    ScopeComponent, Signedness, StaticDataHelperFlavor, SymbolEntity, SymbolName, TemplateArgument,
    Type,
};

const SHORTEN_ALPHABET: &[u8; 63] =
    b"zyxwvutsrqponmlkjihgfedcba0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_";
const BCC32_MANGLE_BUFFER_CAPACITY: usize = 8192;
const DECIMAL_WRITER_GUARD: usize = 0x1ff7;
const U64_DECIMAL_WRITER_GUARD: usize = 0x1fed;

/// Exact fixed-capacity byte writer used by BCC32's mangling globals. All
/// grammar helpers write through this type, so later cursor-sensitive helpers
/// observe saturation at 8192 rather than an unbounded temporary string.
struct MangleBuffer {
    text: String,
}

impl MangleBuffer {
    fn from_str(value: &str) -> Self {
        let mut output = Self {
            text: String::with_capacity(BCC32_MANGLE_BUFFER_CAPACITY.min(value.len())),
        };
        output.push_str(value);
        output
    }

    fn seeded(length: usize) -> Self {
        Self {
            text: "\0".repeat(length.min(BCC32_MANGLE_BUFFER_CAPACITY)),
        }
    }

    fn len(&self) -> usize {
        self.text.len()
    }

    fn push(&mut self, ch: char) {
        if self.text.len() < BCC32_MANGLE_BUFFER_CAPACITY {
            self.text.push(ch);
        }
    }

    fn push_str(&mut self, value: &str) {
        let remaining = BCC32_MANGLE_BUFFER_CAPACITY.saturating_sub(self.text.len());
        let retained = remaining.min(value.len());
        self.text.push_str(&value[..retained]);
    }

    fn fill(&mut self, ch: char, count: usize) {
        for _ in 0..count {
            self.push(ch);
        }
    }

    fn into_string(self) -> String {
        self.text
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncodeError {
    pub message: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EncoderTarget {
    #[default]
    Bcc32Win32,
    Bcc16,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for EncodeError {}

/// Applies BCC32's final decorated-name shortening routine to a checked Rust
/// string.
///
/// Ghidra proof: `bcc32.exe` `0x0047206c`. If the spelling exceeds `limit - 4`,
/// BCC32 sums all discarded bytes and replaces them with four little-endian
/// base-63 digits from the compiler alphabet at `0x0049b77f`.
///
/// # Errors
///
/// Returns an error for non-ASCII or embedded-NUL input. Use
/// [`shorten_bcc32_bytes`] when reproducing the compiler's arbitrary nonzero
/// byte/C-string helper directly.
pub fn shorten_bcc32(spelling: &str, limit: usize) -> Result<String, EncodeError> {
    if !spelling.is_ascii() || spelling.as_bytes().contains(&0) {
        return err("BCC32 string shortening requires ASCII without embedded NUL");
    }
    String::from_utf8(shorten_bcc32_bytes(spelling.as_bytes(), limit)).map_err(|_| EncodeError {
        message: "BCC32 shortening produced a non-ASCII string".to_owned(),
    })
}

/// Applies `mangleShortenIdentifier` (`0x0047206c`) to compiler C-string
/// bytes. The first NUL terminates the spelling exactly as `runtimeStrlen`
/// (`0x004809d0`) does; every preceding byte may participate in the checksum.
#[must_use]
pub fn shorten_bcc32_bytes(spelling: &[u8], limit: usize) -> Vec<u8> {
    let original_length = spelling
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(spelling.len());
    let spelling = &spelling[..original_length];
    if limit < 4 || spelling.len() <= limit - 4 {
        return spelling.to_vec();
    }
    let retained = limit - 4;
    let mut sum = spelling[retained..]
        .iter()
        .fold(0u32, |value, byte| value.wrapping_add(u32::from(*byte)));
    let mut output = spelling[..retained].to_vec();
    let mut digest = [0u8; 4];
    for byte in digest.iter_mut().rev() {
        let digit = (sum % 63).to_le_bytes()[0];
        *byte = SHORTEN_ALPHABET[usize::from(digit)];
        sum /= 63;
    }
    output.extend_from_slice(&digest);
    output
}

/// Encodes a semantic AST without consulting `original_encoding`.
///
/// # Errors
///
/// Returns an error for irreversibly shortened symbols and for special forms
/// whose semantic AST does not retain enough selection data.
pub fn encode_semantic(symbol: &BorlandSymbol) -> Result<String, EncodeError> {
    encode_semantic_for_target(symbol, EncoderTarget::Bcc32Win32)
}

/// Encodes a semantic AST for an explicitly selected compiler target.
///
/// # Errors
///
/// Returns an error for irreversible shortened names, unsupported target
/// conventions, and semantic values outside the recovered canonical domain.
pub fn encode_semantic_for_target(
    symbol: &BorlandSymbol,
    target: EncoderTarget,
) -> Result<String, EncodeError> {
    match symbol {
        BorlandSymbol::Undecorated { text } => Ok(text.clone()),
        BorlandSymbol::RawExceptionHelperIdentifier {
            tag,
            serial,
            identifier,
            ..
        } => {
            validate_identifier(identifier, "raw exception-helper identifier")?;
            Ok(format!(
                "_${}{}${identifier}",
                exception_tag(*tag),
                reverse_base26(*serial)
            ))
        }
        BorlandSymbol::UnscopedAtIdentifier { identifier } => {
            validate_identifier(identifier, "unscoped @ identifier")?;
            Ok(format!("@{identifier}"))
        }
        BorlandSymbol::LegacyLinkerName {
            identifier,
            prefix,
            case,
            parameter_slots,
            provenance,
        } => encode_legacy_linker_name(identifier, *prefix, *case, *parameter_slots, *provenance),
        BorlandSymbol::AddressDerivedLinkerLabel {
            address,
            provenance,
        } => {
            if *provenance != crate::LinkerNameProvenance::Bcc32TextAddressLabel {
                return err("address-derived linker labels require text-emitter provenance");
            }
            let mut value = *address;
            let mut output = String::from("$");
            for _ in 0..8 {
                let nibble = (value & 0x0f).to_le_bytes()[0];
                output.push(char::from(b'a' + nibble));
                value >>= 4;
            }
            Ok(output)
        }
        BorlandSymbol::CurrentFunctionSerialLinkerName {
            serial,
            linker_name,
            provenance,
        } => {
            if *provenance != crate::LinkerNameProvenance::Bcc32CurrentFunctionMetadata {
                return err("serial linker names require current-function metadata provenance");
            }
            let linker_name = encode_current_function_linker_name(linker_name, target)?;
            Ok(format!(
                "{}{}",
                format_bcc32_decimal_u32(*serial),
                linker_name
            ))
        }
        BorlandSymbol::CompilerShortened { .. } => err("shortened symbol lost its semantic tail"),
        BorlandSymbol::FrontendTruncated { .. } => {
            err("frontend-truncated symbol lost its semantic tail")
        }
        BorlandSymbol::Decorated(symbol) => {
            validate_decorated_depth(symbol, 0)?;
            encode_decorated(symbol, target)
        }
    }
}

/// Reproduces the result consumed by `buildCurrentFunctionSerialLinkerName`
/// (`0x0045c6e0`), which calls `mangleBuildLinkerName` directly rather than a
/// textual/OMF sink. Semantic children therefore use the direct
/// `mangleEncodeSymbol` domain, while a raw legacy child retains the mangling
/// writer's 8192-byte limit instead of the sink's 255-byte truncation.
fn encode_current_function_linker_name(
    linker_name: &BorlandSymbol,
    target: EncoderTarget,
) -> Result<String, EncodeError> {
    match linker_name {
        BorlandSymbol::Decorated(decorated) => {
            crate::linker::validate_mangle_encode_symbol_product(linker_name)?;
            if !matches!(decorated.entity, SymbolEntity::Function(_)) {
                return err("serial linker name semantic child must describe the current function");
            }
            encode_semantic_for_target(linker_name, target)
        }
        BorlandSymbol::LegacyLinkerName {
            identifier,
            prefix: crate::LegacyLinkerPrefix::None,
            case: crate::LegacyLinkerCase::Preserve,
            parameter_slots: None,
            provenance: crate::LinkerNameProvenance::Bcc32LegacyEmitter,
        } => {
            // Reuse the public producer validation, but not its linker-sink
            // truncation: cleaned 0x004720f8 returns the raw mangling buffer.
            encode_legacy_linker_name(
                identifier,
                crate::LegacyLinkerPrefix::None,
                crate::LegacyLinkerCase::Preserve,
                None,
                crate::LinkerNameProvenance::Bcc32LegacyEmitter,
            )?;
            Ok(MangleBuffer::from_str(identifier).into_string())
        }
        _ => err("serial linker name child must be an ordinary mangleBuildLinkerName result"),
    }
}

fn encode_legacy_linker_name(
    identifier: &str,
    prefix: crate::LegacyLinkerPrefix,
    case: crate::LegacyLinkerCase,
    parameter_slots: Option<u32>,
    provenance: crate::LinkerNameProvenance,
) -> Result<String, EncodeError> {
    if identifier.is_empty() || !identifier.is_ascii() || identifier.as_bytes().contains(&0) {
        return err("legacy linker spelling must be nonempty ASCII without NUL bytes");
    }
    if prefix != crate::LegacyLinkerPrefix::None && case != crate::LegacyLinkerCase::Preserve {
        return err("legacy linker prefix and case-folding branches are mutually exclusive");
    }
    match (parameter_slots, provenance) {
        (Some(_), crate::LinkerNameProvenance::Bcc32AlternateAliasBuilder) => {
            if prefix == crate::LegacyLinkerPrefix::At || case != crate::LegacyLinkerCase::Preserve
            {
                return err(
                    "alternate aliases allow only an optional underscore and preserved case",
                );
            }
        }
        (None, crate::LinkerNameProvenance::Bcc32LegacyEmitter) => {}
        _ => return err("legacy linker fields do not match compiler producer provenance"),
    }
    let mut raw = match case {
        crate::LegacyLinkerCase::Preserve => identifier.to_owned(),
        crate::LegacyLinkerCase::LowercaseAscii => identifier.to_ascii_lowercase(),
    };
    if let Some(slots) = parameter_slots {
        let bytes = slots.wrapping_mul(4);
        raw.push('@');
        raw.push_str(&format_bcc32_decimal_u32(bytes));
    }
    let prefix = match prefix {
        crate::LegacyLinkerPrefix::None => "",
        crate::LegacyLinkerPrefix::Underscore => "_",
        crate::LegacyLinkerPrefix::At => "@",
    };
    let retained = 255usize.saturating_sub(prefix.len());
    raw.truncate(raw.len().min(retained));
    Ok(format!("{prefix}{raw}"))
}

/// Re-emits the spelling retained by a parsed symbol.
///
/// Unlike [`encode_semantic`], this explicit lossless transport API can emit an
/// irreversibly shortened compiler name by joining its structured retained
/// prefix and digest. It never supplies that spelling to the semantic encoder
/// and never consults an `original_encoding` field.
///
/// # Errors
///
/// Returns an error when a semantic special-name/entity combination cannot be
/// encoded.
pub fn reemit_lossless(symbol: &BorlandSymbol) -> Result<String, EncodeError> {
    match symbol {
        BorlandSymbol::CompilerShortened {
            retained_prefix,
            digest,
            ..
        } => Ok(format!("{retained_prefix}{digest}")),
        BorlandSymbol::FrontendTruncated {
            retained_spelling, ..
        } => Ok(retained_spelling.clone()),
        BorlandSymbol::Decorated(DecoratedSymbol {
            entity:
                SymbolEntity::VirtualThunk {
                    format_version,
                    calling_convention,
                    owner_adjustment,
                    symbol_adjustment,
                    parameter_adjustment,
                },
            ..
        }) => encode_virtual_thunk(
            *format_version,
            *calling_convention,
            [*owner_adjustment, *symbol_adjustment, *parameter_adjustment],
            true,
        ),
        _ => encode_semantic(symbol),
    }
}

#[allow(clippy::too_many_lines)] // One exhaustive dispatch mirrors the recovered producer branches.
fn encode_decorated(
    symbol: &DecoratedSymbol,
    target: EncoderTarget,
) -> Result<String, EncodeError> {
    if let Some(discriminator) = &symbol.name_discriminator {
        validate_decimal(discriminator, "symbol discriminator")?;
    }
    validate_symbol_shape(symbol)?;
    let operator_entity = match &symbol.entity {
        SymbolEntity::EmptyPrefixWrapper { wrapped }
        | SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => wrapped.as_ref(),
        entity => entity,
    };
    validate_operator_signature(&symbol.name, operator_entity)?;
    let output = match &symbol.entity {
        SymbolEntity::TypedDescriptor {
            described_type,
            qualifiers,
            flavor,
        } => {
            let mut output = match flavor {
                crate::DescriptorFlavor::Type => MangleBuffer::from_str("@$xt$"),
                crate::DescriptorFlavor::Published => MangleBuffer::from_str("@$xp$"),
            };
            encode_cv(&mut output, *qualifiers);
            encode_type(&mut output, described_type, &[], target, true)?;
            output.into_string()
        }
        SymbolEntity::VirtualThunk {
            format_version,
            calling_convention,
            owner_adjustment,
            symbol_adjustment,
            parameter_adjustment,
        } => encode_virtual_thunk(
            *format_version,
            *calling_convention,
            [*owner_adjustment, *symbol_adjustment, *parameter_adjustment],
            false,
        )?,
        SymbolEntity::EmptyPrefixWrapper { wrapped } => {
            let mut output = MangleBuffer::from_str("@@");
            for component in &symbol.scope {
                encode_scope_component(&mut output, component, target, false)?;
                output.push('@');
            }
            if let Some(discriminator) = &symbol.name_discriminator {
                output.push_str(discriminator);
            }
            encode_symbol_name(&mut output, &symbol.name, target, false)?;
            if let SymbolEntity::Function(signature) = wrapped.as_ref() {
                output.push('$');
                encode_signature(&mut output, signature, target, false)?;
            }
            output.into_string()
        }
        SymbolEntity::TemplateStaticDataHelper { flavor, wrapped } => {
            let mut output = match flavor {
                StaticDataHelperFlavor::Cf => MangleBuffer::from_str("@@$cf$@"),
                StaticDataHelperFlavor::Exception { tag, serial } => MangleBuffer::from_str(
                    &format!("@_${}{}$@", exception_tag(*tag), reverse_base26(*serial)),
                ),
            };
            for component in &symbol.scope {
                encode_scope_component(&mut output, component, target, false)?;
                output.push('@');
            }
            if let Some(discriminator) = &symbol.name_discriminator {
                output.push_str(discriminator);
            }
            encode_symbol_name(&mut output, &symbol.name, target, false)?;
            if let SymbolEntity::Function(signature) = wrapped.as_ref() {
                output.push('$');
                encode_signature(&mut output, signature, target, false)?;
            }
            output.into_string()
        }
        SymbolEntity::Data
        | SymbolEntity::AnonymousCompilerSlot { .. }
        | SymbolEntity::Function(_) => {
            let mut output = MangleBuffer::from_str("@");
            for component in &symbol.scope {
                encode_scope_component(&mut output, component, target, false)?;
                output.push('@');
            }
            if let Some(discriminator) = &symbol.name_discriminator {
                output.push_str(discriminator);
            }
            encode_symbol_name(&mut output, &symbol.name, target, false)?;
            if let SymbolEntity::Function(signature) = &symbol.entity {
                output.push('$');
                encode_signature(&mut output, signature, target, false)?;
            } else if let SymbolEntity::AnonymousCompilerSlot { flavor } = &symbol.entity {
                output.push_str(match flavor {
                    crate::CompilerSlotFlavor::Vsn => "$vsn",
                    crate::CompilerSlotFlavor::Vsf => "$vsf",
                });
            }
            output.into_string()
        }
    };
    let output = if symbol.legacy_uppercase {
        output.to_ascii_uppercase()
    } else {
        output
    };
    shorten_bcc32(&output, 255)
}

fn encode_symbol_name(
    output: &mut MangleBuffer,
    name: &SymbolName,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    match name {
        SymbolName::Identifier { name } => {
            validate_identifier(name, "symbol identifier")?;
            output.push_str(name);
        }
        SymbolName::CompilerGeneratedIdentifier { name } => {
            validate_compiler_identifier(name)?;
            output.push_str(name);
        }
        SymbolName::Template { name, arguments } => encode_scope_component(
            output,
            &ScopeComponent::Template {
                name: name.clone(),
                arguments: arguments.clone(),
            },
            target,
            force_explicit_pascal,
        )?,
        SymbolName::Constructor => output.push_str("$bctr"),
        SymbolName::Destructor => output.push_str("$bdtr"),
        SymbolName::Operator { operator } => {
            output.push_str("$b");
            output.push_str(operator_token(*operator));
        }
        SymbolName::Conversion {
            target: conversion_target,
        } => {
            output.push_str("$o");
            encode_type(
                output,
                conversion_target,
                &[],
                target,
                force_explicit_pascal,
            )?;
        }
        SymbolName::AnonymousCompilerSlot { index, .. } => {
            if let Some(index) = index {
                output.push_str(&index.to_string());
            }
        }
        SymbolName::TypedDescriptor | SymbolName::VirtualThunk => {
            return err("special symbol name/entity mismatch");
        }
    }
    Ok(())
}

fn encode_signature(
    output: &mut MangleBuffer,
    signature: &FunctionSignature,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    encode_cv(output, signature.qualifiers);
    output.push('q');
    encode_calling_convention(
        output,
        signature.calling_convention,
        signature.save_registers,
        target,
        force_explicit_pascal,
    )?;
    encode_arguments(
        output,
        &signature.parameters,
        signature.variadic,
        target,
        force_explicit_pascal,
    )?;
    Ok(())
}

fn encode_virtual_thunk(
    format_version: u8,
    calling_convention: CallingConvention,
    fields: [i32; 3],
    compatible_signed_magnitude: bool,
) -> Result<String, EncodeError> {
    if !matches!(format_version, 1 | 2) {
        return err("virtual thunk version is outside BCC32's encoding");
    }
    let dispatch_kind = match calling_convention {
        CallingConvention::Cdecl => 1,
        CallingConvention::Pascal => 2,
        CallingConvention::Fastcall => 3,
        CallingConvention::Fortran => 4,
        CallingConvention::Stdcall => 5,
        CallingConvention::Syscall | CallingConvention::Interrupt => {
            return err("virtual thunk calling convention is outside BCC32 Win32's domain");
        }
    };
    let encode_field = |value: i32| {
        if compatible_signed_magnitude && value < 0 {
            format!("N{:X}", value.unsigned_abs())
        } else if compatible_signed_magnitude {
            format!("{value:X}")
        } else {
            // BCC32 0x004710a8 reads only four nibbles from the uint argument.
            let bytes = value.to_le_bytes();
            format!("{:X}", u16::from_le_bytes([bytes[0], bytes[1]]))
        }
    };
    Ok(format!(
        "@$vc{format_version}${}{}${}${}$",
        char::from(b'A' + dispatch_kind),
        encode_field(fields[0]),
        encode_field(fields[1]),
        encode_field(fields[2])
    ))
}

fn validate_operator_signature(
    name: &SymbolName,
    entity: &SymbolEntity,
) -> Result<(), EncodeError> {
    let (SymbolName::Operator { operator }, SymbolEntity::Function(signature)) = (name, entity)
    else {
        return Ok(());
    };
    let is_empty = signature.parameters.is_empty();
    let valid = match operator {
        Operator::AddressOf | Operator::Dereference => signature.parameters.len() <= 1,
        Operator::FunctionCall => is_empty,
        Operator::BitAnd | Operator::Multiply | Operator::Call => !is_empty,
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        err("operator token is inconsistent with BCC32's explicit parameter-count selection")
    }
}

#[allow(clippy::too_many_lines)] // Kept exhaustive so every entity/wrapper shape is locally visible.
fn validate_symbol_shape(symbol: &DecoratedSymbol) -> Result<(), EncodeError> {
    let function_only_name = matches!(
        symbol.name,
        SymbolName::Constructor
            | SymbolName::Destructor
            | SymbolName::Operator { .. }
            | SymbolName::Conversion { .. }
    );
    match &symbol.entity {
        SymbolEntity::EmptyPrefixWrapper { wrapped } => match wrapped.as_ref() {
            SymbolEntity::Data if function_only_name => {
                err("empty-prefix data wrapper cannot carry a function-only name")
            }
            SymbolEntity::Data
                if matches!(
                    symbol.name,
                    SymbolName::TypedDescriptor | SymbolName::VirtualThunk
                ) =>
            {
                err("empty-prefix data wrapper has an incompatible special symbol name")
            }
            SymbolEntity::Data => Ok(()),
            SymbolEntity::Function(_) => {
                if matches!(
                    symbol.name,
                    SymbolName::TypedDescriptor
                        | SymbolName::VirtualThunk
                        | SymbolName::AnonymousCompilerSlot { .. }
                ) {
                    err("empty-prefix function wrapper has an incompatible special symbol name")
                } else {
                    Ok(())
                }
            }
            _ => err("empty-prefix wrapper requires an ordinary data or function entity"),
        },
        SymbolEntity::Data if function_only_name => {
            err("constructor/destructor/operator/conversion names require a function entity")
        }
        SymbolEntity::Function(_) => {
            if matches!(
                symbol.name,
                SymbolName::TypedDescriptor
                    | SymbolName::VirtualThunk
                    | SymbolName::AnonymousCompilerSlot { .. }
            ) {
                err("function entity has an incompatible special symbol name")
            } else {
                Ok(())
            }
        }
        SymbolEntity::AnonymousCompilerSlot { .. } => {
            if matches!(symbol.name, SymbolName::AnonymousCompilerSlot { .. }) {
                Ok(())
            } else {
                err("anonymous compiler-slot entity requires an anonymous slot name")
            }
        }
        SymbolEntity::TypedDescriptor { .. } => {
            if symbol.scope.is_empty()
                && symbol.name_discriminator.is_none()
                && matches!(symbol.name, SymbolName::TypedDescriptor)
                && !symbol.legacy_uppercase
            {
                Ok(())
            } else {
                err("typed descriptor carries ignored or incompatible name/scope fields")
            }
        }
        SymbolEntity::VirtualThunk { .. } => {
            if symbol.scope.is_empty()
                && symbol.name_discriminator.is_none()
                && matches!(symbol.name, SymbolName::VirtualThunk)
                && !symbol.legacy_uppercase
            {
                Ok(())
            } else {
                err("virtual thunk carries ignored or incompatible name/scope fields")
            }
        }
        SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => match wrapped.as_ref() {
            SymbolEntity::Data if function_only_name => {
                err("template-static data wrapper cannot carry a function-only name")
            }
            SymbolEntity::Data
                if matches!(
                    symbol.name,
                    SymbolName::TypedDescriptor | SymbolName::VirtualThunk
                ) =>
            {
                err("template-static data wrapper has an incompatible special symbol name")
            }
            SymbolEntity::Data => Ok(()),
            SymbolEntity::Function(_) => {
                if matches!(
                    symbol.name,
                    SymbolName::TypedDescriptor
                        | SymbolName::VirtualThunk
                        | SymbolName::AnonymousCompilerSlot { .. }
                ) {
                    err("template-static function wrapper has an incompatible special symbol name")
                } else {
                    Ok(())
                }
            }
            _ => err("template-static helper requires an ordinary data or function entity"),
        },
        SymbolEntity::Data => {
            if matches!(
                symbol.name,
                SymbolName::TypedDescriptor | SymbolName::VirtualThunk
            ) {
                err("special symbol name/entity mismatch")
            } else {
                Ok(())
            }
        }
    }
}

fn validate_decorated_depth(symbol: &DecoratedSymbol, depth: usize) -> Result<(), EncodeError> {
    check_depth(depth)?;
    for component in &symbol.scope {
        validate_scope_depth(component, depth + 1)?;
    }
    match &symbol.name {
        SymbolName::Conversion { target } => validate_type_depth(target, depth + 1)?,
        SymbolName::Template { name, arguments } => validate_scope_depth(
            &ScopeComponent::Template {
                name: name.clone(),
                arguments: arguments.clone(),
            },
            depth + 1,
        )?,
        _ => {}
    }
    match &symbol.entity {
        SymbolEntity::EmptyPrefixWrapper { wrapped }
        | SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => {
            if let SymbolEntity::Function(signature) = wrapped.as_ref() {
                validate_signature_depth(signature, depth + 1)
            } else {
                Ok(())
            }
        }
        SymbolEntity::Function(signature) => validate_signature_depth(signature, depth + 1),
        SymbolEntity::TypedDescriptor { described_type, .. } => {
            validate_type_depth(described_type, depth + 1)
        }
        SymbolEntity::Data
        | SymbolEntity::AnonymousCompilerSlot { .. }
        | SymbolEntity::VirtualThunk { .. } => Ok(()),
    }
}

fn validate_signature_depth(
    signature: &FunctionSignature,
    depth: usize,
) -> Result<(), EncodeError> {
    check_depth(depth)?;
    for parameter in &signature.parameters {
        validate_type_depth(parameter, depth + 1)?;
    }
    Ok(())
}

fn validate_scope_depth(component: &ScopeComponent, depth: usize) -> Result<(), EncodeError> {
    check_depth(depth)?;
    match component {
        ScopeComponent::Template { arguments, .. } => {
            for argument in arguments {
                match argument {
                    TemplateArgument::UnsupportedCompilerValue { .. } => {}
                    TemplateArgument::Type { ty }
                    | TemplateArgument::Integral { ty, .. }
                    | TemplateArgument::WideIntegral { ty, .. }
                    | TemplateArgument::GlobalAddress { ty, .. }
                    | TemplateArgument::MemberAddress { ty, .. } => {
                        validate_type_depth(ty, depth + 1)?;
                    }
                }
                match argument {
                    TemplateArgument::GlobalAddress { name, .. } => {
                        validate_scope_depth(name, depth + 1)?;
                    }
                    TemplateArgument::MemberAddress { owner, member, .. } => {
                        validate_scope_depth(owner, depth + 1)?;
                        validate_scope_depth(member, depth + 1)?;
                    }
                    TemplateArgument::UnsupportedCompilerValue { .. }
                    | TemplateArgument::Type { .. }
                    | TemplateArgument::Integral { .. }
                    | TemplateArgument::WideIntegral { .. } => {}
                }
            }
            Ok(())
        }
        ScopeComponent::LocalScope {
            function_scope,
            function_name,
            function_signature,
            ..
        } => {
            for component in function_scope {
                validate_scope_depth(component, depth + 1)?;
            }
            if let SymbolName::Conversion { target } = function_name {
                validate_type_depth(target, depth + 1)?;
            }
            validate_signature_depth(function_signature, depth + 1)
        }
        ScopeComponent::GlobalNamespace
        | ScopeComponent::EmptyIdentifier
        | ScopeComponent::Identifier { .. }
        | ScopeComponent::CompilerGeneratedIdentifier { .. } => Ok(()),
    }
}

#[allow(clippy::too_many_lines)]
fn validate_type_depth(ty: &Type, depth: usize) -> Result<(), EncodeError> {
    check_depth(depth)?;
    match ty {
        Type::Qualified {
            qualifiers,
            ty: inner,
        } => {
            if *qualifiers == CvQualifiers::default() {
                return err("empty qualifier wrappers have no BCC32 compiler-node encoding");
            }
            if matches!(inner.as_ref(), Type::Qualified { .. }) {
                return err("nested qualifier wrappers have no BCC32 compiler-node encoding");
            }
            validate_type_depth(inner, depth + 1)
        }
        Type::Pointer { .. } | Type::Reference { .. } => {
            let mut current = ty;
            loop {
                match current {
                    Type::Pointer {
                        ty,
                        equality_identity,
                        ..
                    }
                    | Type::Reference {
                        ty,
                        equality_identity,
                        ..
                    } => {
                        validate_pointer_equality_identity(*equality_identity)?;
                        current = ty;
                    }
                    _ => return validate_type_depth(current, depth),
                }
            }
        }
        Type::ParameterQualified { ty, .. }
        | Type::ExplicitParameter { ty, .. }
        | Type::ParameterBackReference { ty, .. }
        | Type::Signedness { ty, .. }
        | Type::Array { ty, .. }
        | Type::Closure { ty, .. } => validate_type_depth(ty, depth + 1),
        Type::Function {
            return_type,
            parameters,
            equality_identity,
            ..
        } => {
            validate_function_equality_identity(*equality_identity)?;
            validate_type_depth(return_type, depth + 1)?;
            for parameter in parameters {
                validate_type_depth(parameter, depth + 1)?;
            }
            Ok(())
        }
        Type::MemberPointer {
            class,
            ty,
            identity,
        } => {
            validate_member_pointer_identity(ty, *identity)?;
            for component in class {
                validate_scope_depth(component, depth + 1)?;
            }
            validate_type_depth(ty, depth + 1)
        }
        Type::Named {
            name,
            provenance,
            identity,
        } => {
            if *provenance == crate::NamedTypeProvenance::OrdinaryOrUndiscriminatedLocal
                && !matches!(name.as_slice(), [ScopeComponent::Identifier { .. }])
            {
                return err(
                    "ordinary/local ambiguous provenance requires one unqualified identifier",
                );
            }
            if let crate::NamedTypeIdentity::Known {
                compiler_kind,
                template_declaration_key: Some(_),
                ..
            } = identity
                && (!matches!(compiler_kind, crate::NamedTypeCompilerKind::Named17)
                    || !contains_template_component(name))
            {
                return err(
                    "template declaration identity requires a kind-0x17 named type with a template component",
                );
            }
            if *provenance == crate::NamedTypeProvenance::OrdinaryOrUndiscriminatedLocal
                && !matches!(identity, crate::NamedTypeIdentity::UnknownFromMangledBytes)
            {
                return err(
                    "ambiguous ordinary/local named types cannot claim known declaration identity",
                );
            }
            for component in name {
                validate_scope_depth(component, depth + 1)?;
            }
            Ok(())
        }
        Type::LocalNamed {
            function_scope,
            function_name,
            function_signature,
            ..
        } => {
            for component in function_scope {
                validate_scope_depth(component, depth + 1)?;
            }
            if let SymbolName::Conversion { target } = function_name.as_ref() {
                validate_type_depth(target, depth + 1)?;
            }
            validate_signature_depth(function_signature, depth + 1)
        }
        Type::Unknown
        | Type::AnonymousOrEmpty
        | Type::KnownAnonymousOrEmpty { .. }
        | Type::Primitive { .. }
        | Type::InternalIdentityValue { .. } => Ok(()),
    }
}

fn validate_pointer_equality_identity(
    identity: crate::PointerTypeEqualityIdentity,
) -> Result<(), EncodeError> {
    if let crate::PointerTypeEqualityIdentity::Known {
        non_emitted_qualifier_bits,
    } = identity
        && non_emitted_qualifier_bits & 0x83 != 0
    {
        return err("pointer equality identity may contain only non-emitted qualifier bits");
    }
    Ok(())
}

fn validate_function_equality_identity(
    identity: crate::FunctionTypeEqualityIdentity,
) -> Result<(), EncodeError> {
    if let crate::FunctionTypeEqualityIdentity::Known {
        non_emitted_comparison_bits,
        ..
    } = identity
        && non_emitted_comparison_bits & !0xf349 != 0
    {
        return err(
            "function equality identity contains bits outside BCC32's non-emitted comparison mask",
        );
    }
    Ok(())
}

fn validate_member_pointer_identity(
    ty: &Type,
    identity: crate::MemberPointerIdentity,
) -> Result<(), EncodeError> {
    let crate::MemberPointerIdentity::Known { qualifier_bits, .. } = identity else {
        return Ok(());
    };
    let emitted_bits = match ty {
        Type::Qualified { qualifiers, .. } => {
            u8::from(qualifiers.is_const) | (u8::from(qualifiers.is_volatile) << 1)
        }
        _ => 0,
    };
    if qualifier_bits & 3 != emitted_bits {
        return err("member-pointer qualifier identity does not match emitted x/w qualifiers");
    }
    Ok(())
}

fn check_depth(depth: usize) -> Result<(), EncodeError> {
    if depth == usize::MAX {
        err("semantic AST nesting counter overflowed")
    } else {
        Ok(())
    }
}

fn encode_arguments(
    output: &mut MangleBuffer,
    parameters: &[Type],
    variadic: bool,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    if matches!(
        parameters,
        [Type::Primitive {
            primitive: PrimitiveType::Void
        }]
    ) {
        return err("use an empty parameter vector for BCC32's canonical `v` sentinel");
    }
    if parameters.is_empty() {
        output.push('v');
        if variadic {
            output.push('e');
        }
        return Ok(());
    }
    let mut prior = Vec::<&Type>::new();
    for parameter in parameters {
        encode_parameter(output, parameter, &prior, target, force_explicit_pascal)?;
        prior.push(parameter_raw_type(parameter));
    }
    if variadic {
        output.push('e');
    }
    Ok(())
}

fn encode_parameter(
    output: &mut MangleBuffer,
    ty: &Type,
    prior: &[&Type],
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    let (parameter_qualifiers, raw_type) = match ty {
        Type::ParameterQualified { qualifiers, ty } => (*qualifiers, ty.as_ref()),
        Type::ExplicitParameter { qualifiers, ty } => {
            if (*qualifiers != CvQualifiers::default() || backref_eligible(ty))
                && let Some(index) = prior
                    .iter()
                    .position(|candidate| compiler_equivalence_forced(candidate, ty))
                && index < 35
            {
                return err(format!(
                    "explicit parameter bypasses mandatory compiler back-reference t{}",
                    index + 1
                ));
            }
            encode_cv(output, *qualifiers);
            return encode_type(output, ty, prior, target, force_explicit_pascal);
        }
        Type::ParameterBackReference {
            qualifiers,
            index,
            ty,
        } => {
            let zero_based = usize::from(*index)
                .checked_sub(1)
                .ok_or_else(|| EncodeError {
                    message: "parameter back-reference index must be in 1..=35".to_owned(),
                })?;
            if zero_based >= prior.len() || *index > 35 || *prior[zero_based] != **ty {
                return err("parameter back-reference does not resolve to its structured type");
            }
            encode_cv(output, *qualifiers);
            return encode_backref(output, usize::from(*index));
        }
        ty => (CvQualifiers::default(), ty),
    };
    encode_cv(output, parameter_qualifiers);
    if parameter_qualifiers != CvQualifiers::default()
        && let Some(index) = prior
            .iter()
            .position(|candidate| canonical_backref_equivalent(candidate, raw_type))
        && index < 35
    {
        return encode_backref(output, index + 1);
    }
    if backref_eligible(raw_type)
        && let Some(index) = prior
            .iter()
            .position(|candidate| canonical_backref_equivalent(candidate, raw_type))
        && index < 35
    {
        return encode_backref(output, index + 1);
    }
    encode_type(output, raw_type, prior, target, force_explicit_pascal)
}

fn parameter_raw_type(ty: &Type) -> &Type {
    match ty {
        Type::ParameterQualified { ty, .. }
        | Type::ExplicitParameter { ty, .. }
        | Type::ParameterBackReference { ty, .. } => ty,
        ty => ty,
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn canonical_backref_equivalent(lhs: &Type, rhs: &Type) -> bool {
    fn strip_signed_alias(ty: &Type) -> &Type {
        match ty {
            Type::Signedness {
                signedness: Signedness::Signed,
                ty,
            } if matches!(
                ty.as_ref(),
                Type::Primitive {
                    primitive: PrimitiveType::Short
                        | PrimitiveType::Int
                        | PrimitiveType::Long
                        | PrimitiveType::Int64
                }
            ) =>
            {
                ty
            }
            ty => ty,
        }
    }
    let mut lhs = strip_signed_alias(lhs);
    let mut rhs = strip_signed_alias(rhs);
    while let (
        Type::Pointer {
            ty: lhs_ty,
            indirection_family: lhs_family,
            equality_identity: lhs_identity,
        },
        Type::Pointer {
            ty: rhs_ty,
            indirection_family: rhs_family,
            equality_identity: rhs_identity,
        },
    )
    | (
        Type::Reference {
            ty: lhs_ty,
            indirection_family: lhs_family,
            equality_identity: lhs_identity,
        },
        Type::Reference {
            ty: rhs_ty,
            indirection_family: rhs_family,
            equality_identity: rhs_identity,
        },
    ) = (lhs, rhs)
    {
        if lhs_family != rhs_family || !pointer_identities_equivalent(*lhs_identity, *rhs_identity)
        {
            return false;
        }
        lhs = strip_signed_alias(lhs_ty);
        rhs = strip_signed_alias(rhs_ty);
    }
    match (lhs, rhs) {
        (
            Type::Array {
                dimensions: lhs_dimensions,
                ty: lhs_ty,
            },
            Type::Array {
                dimensions: rhs_dimensions,
                ty: rhs_ty,
            },
        ) => {
            lhs_dimensions.len() == rhs_dimensions.len()
                && lhs_dimensions
                    .iter()
                    .zip(rhs_dimensions)
                    .all(|(lhs, rhs)| lhs.is_none() || rhs.is_none() || lhs == rhs)
                && canonical_backref_equivalent(lhs_ty, rhs_ty)
        }
        (
            Type::Qualified {
                qualifiers: lhs_qualifiers,
                ty: lhs_ty,
            },
            Type::Qualified {
                qualifiers: rhs_qualifiers,
                ty: rhs_ty,
            },
        ) => lhs_qualifiers == rhs_qualifiers && canonical_backref_equivalent(lhs_ty, rhs_ty),
        (lhs @ Type::Function { .. }, rhs @ Type::Function { .. }) => {
            function_types_equivalent(lhs, rhs, false)
        }
        (
            Type::Named {
                name: lhs,
                identity:
                    crate::NamedTypeIdentity::Known {
                        type_node_key: lhs_node,
                        compiler_kind: lhs_kind,
                        template_declaration_key: lhs_declaration,
                    },
                ..
            },
            Type::Named {
                name: rhs,
                identity:
                    crate::NamedTypeIdentity::Known {
                        type_node_key: rhs_node,
                        compiler_kind: rhs_kind,
                        template_declaration_key: rhs_declaration,
                    },
                ..
            },
        ) => {
            lhs_kind == rhs_kind
                && if lhs_node == rhs_node {
                    lhs == rhs
                } else {
                    matches!(lhs_kind, crate::NamedTypeCompilerKind::Named17)
                        && matches!((lhs_declaration, rhs_declaration), (Some(lhs), Some(rhs)) if lhs == rhs)
                        && contains_template_component(lhs)
                        && contains_template_component(rhs)
                        && named_components_equivalent(lhs, rhs)
                }
        }
        (
            Type::MemberPointer {
                class: lhs_class,
                ty: lhs_ty,
                identity:
                    crate::MemberPointerIdentity::Known {
                        producer_key: lhs_key,
                        qualifier_bits: lhs_qualifiers,
                    },
            },
            Type::MemberPointer {
                class: rhs_class,
                ty: rhs_ty,
                identity:
                    crate::MemberPointerIdentity::Known {
                        producer_key: rhs_key,
                        qualifier_bits: rhs_qualifiers,
                    },
            },
        ) => {
            lhs_key == rhs_key
                && lhs_qualifiers == rhs_qualifiers
                && lhs_class == rhs_class
                && canonical_backref_equivalent(lhs_ty, rhs_ty)
        }
        (
            Type::Closure {
                flavor: lhs_flavor,
                ty: lhs_ty,
                identity:
                    crate::ClosureIdentity::Known {
                        metadata_word: lhs_word,
                        metadata_byte: lhs_byte,
                        has_ignored_leading_parameter: _,
                    },
            },
            Type::Closure {
                flavor: rhs_flavor,
                ty: rhs_ty,
                identity:
                    crate::ClosureIdentity::Known {
                        metadata_word: rhs_word,
                        metadata_byte: rhs_byte,
                        has_ignored_leading_parameter: _,
                    },
            },
        ) => {
            lhs_flavor == rhs_flavor
                && lhs_word == rhs_word
                && lhs_byte == rhs_byte
                && closure_nested_shapes_equivalent(lhs_ty, rhs_ty)
        }
        (
            Type::KnownAnonymousOrEmpty {
                compiler_kind: lhs_kind,
                producer_key: lhs_key,
            },
            Type::KnownAnonymousOrEmpty {
                compiler_kind: rhs_kind,
                producer_key: rhs_key,
            },
        ) => lhs_kind == rhs_kind && lhs_key == rhs_key,
        (
            Type::InternalIdentityValue {
                identity_value: lhs_value,
                comparison_enabled: true,
                producer_key: lhs_key,
            },
            Type::InternalIdentityValue {
                identity_value: rhs_value,
                comparison_enabled: true,
                producer_key: rhs_key,
            },
        ) => {
            matches!((lhs_key, rhs_key), (Some(lhs), Some(rhs)) if lhs == rhs)
                || lhs_value == rhs_value
        }
        (
            Type::InternalIdentityValue {
                producer_key: Some(lhs_key),
                ..
            },
            Type::InternalIdentityValue {
                producer_key: Some(rhs_key),
                ..
            },
        ) if lhs_key == rhs_key => true,
        (Type::Named { .. }, Type::Named { .. })
        | (Type::MemberPointer { .. }, Type::MemberPointer { .. })
        | (Type::Closure { .. }, Type::Closure { .. })
        | (Type::AnonymousOrEmpty | Type::KnownAnonymousOrEmpty { .. }, Type::AnonymousOrEmpty)
        | (Type::AnonymousOrEmpty, Type::KnownAnonymousOrEmpty { .. })
        | (Type::InternalIdentityValue { .. }, Type::InternalIdentityValue { .. }) => false,
        _ => lhs == rhs,
    }
}

/// Returns true only when the emitted type bytes themselves prove that
/// `compilerTypesEquivalent` must succeed. Hidden compiler identities keep
/// pointer, function, named, closure, and internal nodes out of this relation.
pub(crate) fn compiler_equivalence_forced(lhs: &Type, rhs: &Type) -> bool {
    fn strip_signed_alias(ty: &Type) -> &Type {
        match ty {
            Type::Signedness {
                signedness: Signedness::Signed,
                ty,
            } if matches!(
                ty.as_ref(),
                Type::Primitive {
                    primitive: PrimitiveType::Short
                        | PrimitiveType::Int
                        | PrimitiveType::Long
                        | PrimitiveType::Int64
                }
            ) =>
            {
                ty
            }
            ty => ty,
        }
    }
    let lhs = strip_signed_alias(lhs);
    let rhs = strip_signed_alias(rhs);
    match (lhs, rhs) {
        (Type::Primitive { primitive: lhs }, Type::Primitive { primitive: rhs }) => lhs == rhs,
        (
            Type::Signedness {
                signedness: lhs_sign,
                ty: lhs_ty,
            },
            Type::Signedness {
                signedness: rhs_sign,
                ty: rhs_ty,
            },
        ) => lhs_sign == rhs_sign && compiler_equivalence_forced(lhs_ty, rhs_ty),
        (
            Type::Qualified {
                qualifiers: lhs_cv,
                ty: lhs_ty,
            },
            Type::Qualified {
                qualifiers: rhs_cv,
                ty: rhs_ty,
            },
        ) => lhs_cv == rhs_cv && compiler_equivalence_forced(lhs_ty, rhs_ty),
        (
            Type::Array {
                dimensions: lhs_dims,
                ty: lhs_ty,
            },
            Type::Array {
                dimensions: rhs_dims,
                ty: rhs_ty,
            },
        ) => {
            lhs_dims.len() == rhs_dims.len()
                && lhs_dims
                    .iter()
                    .zip(rhs_dims)
                    .all(|(lhs, rhs)| lhs.is_none() || rhs.is_none() || lhs == rhs)
                && compiler_equivalence_forced(lhs_ty, rhs_ty)
        }
        _ => false,
    }
}

fn pointer_identities_equivalent(
    lhs: crate::PointerTypeEqualityIdentity,
    rhs: crate::PointerTypeEqualityIdentity,
) -> bool {
    matches!(
        (lhs, rhs),
        (
            crate::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: lhs_bits,
            },
            crate::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: rhs_bits,
            }
        ) if lhs_bits == rhs_bits
    )
}

fn function_types_equivalent(lhs: &Type, rhs: &Type, closure_shape: bool) -> bool {
    let (
        Type::Function {
            return_type: lhs_return,
            parameters: lhs_parameters,
            variadic: lhs_variadic,
            calling_convention: lhs_convention,
            save_registers: lhs_save,
            equality_identity:
                crate::FunctionTypeEqualityIdentity::Known {
                    non_emitted_comparison_bits: lhs_bits,
                    prototype_mismatch_allowed: lhs_mismatch_allowed,
                },
        },
        Type::Function {
            return_type: rhs_return,
            parameters: rhs_parameters,
            variadic: rhs_variadic,
            calling_convention: rhs_convention,
            save_registers: rhs_save,
            equality_identity:
                crate::FunctionTypeEqualityIdentity::Known {
                    non_emitted_comparison_bits: rhs_bits,
                    prototype_mismatch_allowed: rhs_mismatch_allowed,
                },
        },
    ) = (lhs, rhs)
    else {
        return false;
    };
    let hidden_mask = if closure_shape { 0xf341 } else { 0x7341 };
    if (lhs_bits & hidden_mask) != (rhs_bits & hidden_mask) || lhs_variadic != rhs_variadic {
        return false;
    }
    if lhs_convention != rhs_convention
        || lhs_save != rhs_save
        || !canonical_backref_equivalent(lhs_return, rhs_return)
    {
        return false;
    }
    let lhs_prototype = lhs_bits & 8 != 0;
    let rhs_prototype = rhs_bits & 8 != 0;
    if !closure_shape {
        match (lhs_prototype, rhs_prototype) {
            (false, true) if !lhs_mismatch_allowed => return false,
            (true, false) if !rhs_mismatch_allowed => return false,
            (false, false) => {}
            _ => return true,
        }
    } else if lhs_prototype != rhs_prototype {
        return false;
    }
    lhs_parameters.len() == rhs_parameters.len()
        && lhs_parameters.iter().zip(rhs_parameters).all(|(lhs, rhs)| {
            canonical_backref_equivalent(parameter_raw_type(lhs), parameter_raw_type(rhs))
        })
}

fn closure_nested_shapes_equivalent(lhs: &Type, rhs: &Type) -> bool {
    match (lhs, rhs) {
        (
            Type::Pointer {
                ty: lhs_ty,
                indirection_family: lhs_family,
                equality_identity: lhs_identity,
            },
            Type::Pointer {
                ty: rhs_ty,
                indirection_family: rhs_family,
                equality_identity: rhs_identity,
            },
        )
        | (
            Type::Reference {
                ty: lhs_ty,
                indirection_family: lhs_family,
                equality_identity: lhs_identity,
            },
            Type::Reference {
                ty: rhs_ty,
                indirection_family: rhs_family,
                equality_identity: rhs_identity,
            },
        ) => {
            lhs_family == rhs_family
                && pointer_identities_equivalent(*lhs_identity, *rhs_identity)
                && closure_nested_shapes_equivalent(lhs_ty, rhs_ty)
        }
        (lhs @ Type::Function { .. }, rhs @ Type::Function { .. }) => {
            function_types_equivalent(lhs, rhs, true)
        }
        _ => canonical_backref_equivalent(lhs, rhs),
    }
}

fn named_components_equivalent(lhs: &[ScopeComponent], rhs: &[ScopeComponent]) -> bool {
    lhs.len() == rhs.len()
        && lhs.iter().zip(rhs).all(|(lhs, rhs)| match (lhs, rhs) {
            (
                ScopeComponent::Template {
                    name: lhs_name,
                    arguments: lhs_arguments,
                },
                ScopeComponent::Template {
                    name: rhs_name,
                    arguments: rhs_arguments,
                },
            ) => {
                lhs_name == rhs_name
                    && lhs_arguments.len() == rhs_arguments.len()
                    && lhs_arguments
                        .iter()
                        .zip(rhs_arguments)
                        .all(|(lhs, rhs)| template_arguments_equivalent(lhs, rhs))
            }
            _ => lhs == rhs,
        })
}

fn contains_template_component(name: &[ScopeComponent]) -> bool {
    name.iter()
        .any(|component| matches!(component, ScopeComponent::Template { .. }))
}

#[allow(clippy::too_many_lines)]
fn template_arguments_equivalent(lhs: &TemplateArgument, rhs: &TemplateArgument) -> bool {
    match (lhs, rhs) {
        (
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(0),
                ..
            },
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(0),
                ..
            },
        ) => true,
        (
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(8),
                identity:
                    crate::UnsupportedCompilerValueIdentity::KnownWords {
                        payload_low: lhs_low,
                        payload_high: lhs_high,
                    },
            },
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(8),
                identity:
                    crate::UnsupportedCompilerValueIdentity::KnownWords {
                        payload_low: rhs_low,
                        payload_high: rhs_high,
                    },
            },
        ) => lhs_low == rhs_low && lhs_high == rhs_high,
        (
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(lhs_kind),
                identity:
                    crate::UnsupportedCompilerValueIdentity::KnownRecursiveGraph {
                        root: lhs_root,
                        nodes: lhs_nodes,
                    },
            },
            TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(rhs_kind),
                identity:
                    crate::UnsupportedCompilerValueIdentity::KnownRecursiveGraph {
                        root: rhs_root,
                        nodes: rhs_nodes,
                    },
            },
        ) => {
            lhs_kind == rhs_kind
                && recursive_template_graphs_equivalent(
                    *lhs_kind, *lhs_root, lhs_nodes, *rhs_root, rhs_nodes,
                )
        }
        (TemplateArgument::Type { ty: lhs }, TemplateArgument::Type { ty: rhs }) => {
            canonical_backref_equivalent(lhs, rhs)
        }
        (
            TemplateArgument::WideIntegral {
                value: crate::WideIntegralValue::ProducerKnownRaw { raw_value: lhs },
                ..
            },
            TemplateArgument::WideIntegral {
                value: crate::WideIntegralValue::ProducerKnownRaw { raw_value: rhs },
                ..
            },
        ) => lhs == rhs,
        (
            TemplateArgument::GlobalAddress {
                ty: _,
                identity:
                    crate::GlobalAddressIdentity::Known {
                        qualified_target: lhs_target,
                        payload_discriminator: lhs_discriminator,
                    },
                ..
            },
            TemplateArgument::GlobalAddress {
                ty: _,
                identity:
                    crate::GlobalAddressIdentity::Known {
                        qualified_target: rhs_target,
                        payload_discriminator: rhs_discriminator,
                    },
                ..
            },
        ) => lhs_target == rhs_target && lhs_discriminator == rhs_discriminator,
        (
            TemplateArgument::MemberAddress {
                ty: _,
                identity:
                    crate::MemberAddressIdentity::Known {
                        qualified_member: lhs_member,
                    },
                ..
            },
            TemplateArgument::MemberAddress {
                ty: _,
                identity:
                    crate::MemberAddressIdentity::Known {
                        qualified_member: rhs_member,
                    },
                ..
            },
        ) => lhs_member == rhs_member,
        (
            TemplateArgument::UnsupportedCompilerValue { .. },
            TemplateArgument::UnsupportedCompilerValue { .. },
        )
        | (TemplateArgument::GlobalAddress { .. }, TemplateArgument::GlobalAddress { .. })
        | (TemplateArgument::MemberAddress { .. }, TemplateArgument::MemberAddress { .. })
        | (TemplateArgument::WideIntegral { .. }, TemplateArgument::WideIntegral { .. }) => false,
        _ => lhs == rhs,
    }
}

fn backref_eligible(ty: &Type) -> bool {
    match ty {
        Type::Primitive {
            primitive: PrimitiveType::Bool | PrimitiveType::InternalUr,
        }
        | Type::KnownAnonymousOrEmpty { .. }
        | Type::Named { .. }
        | Type::LocalNamed { .. }
        | Type::Pointer { .. }
        | Type::Reference { .. }
        | Type::Array { .. }
        | Type::Function { .. }
        | Type::MemberPointer { .. }
        | Type::Closure { .. } => true,
        Type::Unknown
        | Type::AnonymousOrEmpty
        | Type::Primitive { .. }
        | Type::InternalIdentityValue { .. } => false,
        Type::Signedness { ty, .. }
        | Type::Qualified { ty, .. }
        | Type::ParameterQualified { ty, .. }
        | Type::ExplicitParameter { ty, .. }
        | Type::ParameterBackReference { ty, .. } => backref_eligible(ty),
    }
}

#[allow(clippy::only_used_in_recursion, clippy::too_many_lines)]
fn encode_type(
    output: &mut MangleBuffer,
    ty: &Type,
    backrefs: &[&Type],
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    match ty {
        Type::Unknown => output.push('?'),
        Type::AnonymousOrEmpty | Type::KnownAnonymousOrEmpty { .. } => output.push('0'),
        Type::InternalIdentityValue { .. } => {
            return err("BCC32 kind 0x1c has no recovered producer token");
        }
        Type::Primitive {
            primitive: PrimitiveType::Bool,
        } => output.push_str("4bool"),
        Type::Primitive {
            primitive: PrimitiveType::InternalUr,
        } => output.push_str("ur"),
        Type::Primitive { primitive } => output.push(match primitive {
            PrimitiveType::Void => 'v',
            PrimitiveType::Char => 'c',
            PrimitiveType::Wchar => 'b',
            PrimitiveType::Short => 's',
            PrimitiveType::Int => 'i',
            PrimitiveType::Long => 'l',
            PrimitiveType::Float => 'f',
            PrimitiveType::Double => 'd',
            PrimitiveType::LongDouble => 'g',
            PrimitiveType::Int64 => 'j',
            PrimitiveType::Bool | PrimitiveType::InternalUr => {
                unreachable!("handled above")
            }
            PrimitiveType::Ellipsis => {
                return err("ellipsis is a function variadic flag, not a BCC32 type token");
            }
            PrimitiveType::Signed => return err("standalone signed primitive has no BCC32 token"),
            PrimitiveType::Unsigned => {
                return err("standalone unsigned primitive has no BCC32 token");
            }
        }),
        Type::Named {
            name, provenance, ..
        } => {
            if *provenance == crate::NamedTypeProvenance::OrdinaryOrUndiscriminatedLocal
                && !matches!(name.as_slice(), [ScopeComponent::Identifier { .. }])
            {
                return err(
                    "ordinary/local ambiguous provenance requires one unqualified identifier",
                );
            }
            if let [ScopeComponent::LocalScope { .. }] = name.as_slice() {
                encode_scope_component(output, &name[0], target, force_explicit_pascal)?;
                output.push('@');
            } else if let [ScopeComponent::Identifier { name }] = name.as_slice() {
                validate_identifier(name, "type identifier")?;
                append_decimal_guarded(output, &name.len().to_string());
                output.push_str(name);
            } else {
                encode_length_name(output, name, target, force_explicit_pascal)?;
            }
        }
        Type::LocalNamed {
            name,
            discriminator,
            function_scope,
            function_name,
            function_signature,
        } => {
            validate_identifier(name, "local type identifier")?;
            validate_decimal(discriminator, "local-type discriminator")?;
            append_decimal_guarded(output, &name.len().to_string());
            output.push_str(name);
            output.push_str(discriminator);
            output.push('@');
            for component in function_scope {
                encode_scope_component(output, component, target, force_explicit_pascal)?;
                output.push('@');
            }
            encode_symbol_name(
                output,
                function_name.as_ref(),
                target,
                force_explicit_pascal,
            )?;
            output.push('$');
            encode_signature(output, function_signature, target, force_explicit_pascal)?;
            output.push('@');
        }
        Type::Qualified { qualifiers, ty } => {
            encode_cv(output, *qualifiers);
            encode_type(output, ty, backrefs, target, force_explicit_pascal)?;
        }
        Type::ParameterQualified { .. }
        | Type::ExplicitParameter { .. }
        | Type::ParameterBackReference { .. } => {
            return err("parameter encoding wrappers are valid only in parameter vectors");
        }
        Type::Signedness { signedness, ty } => {
            encode_signedness(output, *signedness, ty)?;
        }
        Type::Pointer { .. } | Type::Reference { .. } => {
            encode_indirection_chain(output, ty, backrefs, target, force_explicit_pascal)?;
        }
        Type::Array { dimensions, ty } => {
            if dimensions.is_empty() {
                return err("BCC32 arrays require at least one dimension");
            }
            for dimension in dimensions {
                output.push('a');
                match dimension {
                    Some(value) if (1..=u64::from(u32::MAX)).contains(value) => {
                        append_decimal_guarded(
                            output,
                            &format_bcc32_decimal_u32(
                                u32::try_from(*value).expect("range checked above"),
                            ),
                        );
                    }
                    Some(_) => {
                        return err("BCC32 known array bounds must be in 1..=u32::MAX");
                    }
                    None => output.push('0'),
                }
                output.push('$');
            }
            encode_type(output, ty, backrefs, target, force_explicit_pascal)?;
        }
        Type::Function {
            return_type,
            parameters,
            variadic,
            calling_convention,
            save_registers,
            ..
        } => {
            output.push('q');
            encode_calling_convention(
                output,
                *calling_convention,
                *save_registers,
                target,
                force_explicit_pascal,
            )?;
            encode_arguments(output, parameters, *variadic, target, force_explicit_pascal)?;
            output.push('$');
            encode_type(output, return_type, &[], target, force_explicit_pascal)?;
        }
        Type::MemberPointer { class, ty, .. } => {
            output.push('M');
            encode_length_name(output, class, target, force_explicit_pascal)?;
            encode_type(output, ty, backrefs, target, force_explicit_pascal)?;
        }
        Type::Closure { flavor, ty, .. } => {
            output.push('y');
            output.push(match flavor {
                ClosureFlavor::Near => 'n',
                ClosureFlavor::Far => 'f',
            });
            encode_type(output, ty, backrefs, target, force_explicit_pascal)?;
        }
    }
    Ok(())
}

fn encode_indirection_chain(
    output: &mut MangleBuffer,
    ty: &Type,
    backrefs: &[&Type],
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    let mut current = ty;
    loop {
        match current {
            Type::Pointer {
                ty,
                indirection_family,
                ..
            } => {
                if *indirection_family == IndirectionFamily::Kind14
                    && matches!(ty.as_ref(), Type::Qualified { .. })
                {
                    return err("BCC32 kind-0x14 indirections do not emit direct x/w qualifiers");
                }
                output.push_str(match indirection_family {
                    IndirectionFamily::Kind11 => "p",
                    IndirectionFamily::Kind13 => "n",
                    IndirectionFamily::Kind14 => "up",
                });
                current = ty;
            }
            Type::Reference {
                ty,
                indirection_family,
                ..
            } => {
                if *indirection_family == IndirectionFamily::Kind14
                    && matches!(ty.as_ref(), Type::Qualified { .. })
                {
                    return err("BCC32 kind-0x14 indirections do not emit direct x/w qualifiers");
                }
                output.push_str(match indirection_family {
                    IndirectionFamily::Kind11 => "r",
                    IndirectionFamily::Kind13 => "m",
                    IndirectionFamily::Kind14 => "um",
                });
                current = ty;
            }
            _ => return encode_type(output, current, backrefs, target, force_explicit_pascal),
        }
    }
}

fn append_decimal_guarded(output: &mut MangleBuffer, value: &str) {
    if output.len() < DECIMAL_WRITER_GUARD {
        output.push_str(value);
    }
}

/// BCC32's radix-10 runtime wrapper enables signed formatting even though its
/// callers pass a 32-bit word. The word's bit pattern is therefore rendered as
/// an `i32`; hexadecimal and reverse-base encoders do not use this helper.
pub(crate) fn format_bcc32_decimal_u32(value: u32) -> String {
    i32::from_ne_bytes(value.to_ne_bytes()).to_string()
}

fn append_u64_decimal_guarded(output: &mut MangleBuffer, value: &str) {
    if output.len() < U64_DECIMAL_WRITER_GUARD {
        output.push_str(value);
    }
}

fn encode_signedness(
    output: &mut MangleBuffer,
    signedness: Signedness,
    ty: &Type,
) -> Result<(), EncodeError> {
    let Type::Primitive { primitive } = ty else {
        return err("BCC32 signedness applies only to integer primitive types");
    };
    let token = match (signedness, primitive) {
        (Signedness::Signed, PrimitiveType::Char) => "zc",
        (Signedness::Signed, PrimitiveType::Short) => "s",
        (Signedness::Signed, PrimitiveType::Int) => "i",
        (Signedness::Signed, PrimitiveType::Long) => "l",
        (Signedness::Signed, PrimitiveType::Int64) => "j",
        (Signedness::Unsigned, PrimitiveType::Char) => "uc",
        (Signedness::Unsigned, PrimitiveType::Short) => "us",
        (Signedness::Unsigned, PrimitiveType::Int) => "ui",
        (Signedness::Unsigned, PrimitiveType::Long) => "ul",
        (Signedness::Unsigned, PrimitiveType::Int64) => "uj",
        _ => return err("signedness/type combination has no BCC32 primitive-table token"),
    };
    output.push_str(token);
    Ok(())
}

fn encode_length_name(
    output: &mut MangleBuffer,
    name: &[ScopeComponent],
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    let remaining = BCC32_MANGLE_BUFFER_CAPACITY.saturating_sub(output.len());
    if remaining < 6 {
        output.fill('X', remaining);
        return Ok(());
    }
    // BCC32 `0x00471384` reserves six `X` bytes, emits the payload into the
    // fixed buffer, then replaces the reservation with the decimal byte count.
    // Seed a staging string to make recursively nested length names observe the
    // same absolute buffer position.
    let payload_start = output.len() + 6;
    let mut encoded = MangleBuffer::seeded(payload_start);
    for (index, component) in name.iter().enumerate() {
        if index != 0 {
            encoded.push('@');
        }
        encode_scope_component(&mut encoded, component, target, force_explicit_pascal)?;
    }
    let encoded = encoded.into_string();
    let payload = &encoded[payload_start..];
    output.push_str(&payload.len().to_string());
    output.push_str(payload);
    Ok(())
}

#[allow(clippy::too_many_lines)] // One dispatch mirrors the recovered identifier/template switch.
fn encode_scope_component(
    output: &mut MangleBuffer,
    component: &ScopeComponent,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    match component {
        ScopeComponent::GlobalNamespace | ScopeComponent::EmptyIdentifier => {}
        ScopeComponent::Identifier { name } => {
            validate_identifier(name, "scope identifier")?;
            output.push_str(name);
        }
        ScopeComponent::CompilerGeneratedIdentifier { name } => {
            validate_compiler_identifier(name)?;
            output.push_str(name);
        }
        ScopeComponent::Template { name, arguments } => {
            validate_identifier(name, "template identifier")?;
            output.push('%');
            output.push_str(name);
            for argument in arguments {
                output.push('$');
                match argument {
                    TemplateArgument::UnsupportedCompilerValue {
                        compiler_kind,
                        identity,
                    } => {
                        if compiler_kind.is_some_and(|kind| matches!(kind, 1 | 2 | 3 | 5)) {
                            return err(
                                "body-producing template value kinds require their semantic variant",
                            );
                        }
                        validate_unsupported_value_identity(*compiler_kind, identity)?;
                    }
                    TemplateArgument::Type { ty } => {
                        output.push('t');
                        encode_type(output, ty, &[], target, force_explicit_pascal)?;
                    }
                    TemplateArgument::Integral { ty, value } => {
                        output.push('i');
                        encode_type(output, ty, &[], target, force_explicit_pascal)?;
                        output.push('$');
                        validate_integral(value, ty)?;
                        append_decimal_guarded(output, value);
                    }
                    TemplateArgument::WideIntegral { ty, value } => {
                        output.push('j');
                        encode_type(output, ty, &[], target, force_explicit_pascal)?;
                        output.push('$');
                        match value {
                            crate::WideIntegralValue::ProducerKnownRaw { raw_value } => {
                                if *raw_value != 0 {
                                    // `0x004711d8` destructively replaces the value with
                                    // each remainder and stops once that remainder is zero.
                                    // Consequently all trailing decimal zeroes disappear.
                                    let digits = raw_value.to_string();
                                    append_u64_decimal_guarded(
                                        output,
                                        digits.trim_end_matches('0'),
                                    );
                                }
                            }
                            crate::WideIntegralValue::EmittedUnknownRaw { digits } => {
                                validate_wide_integral_digits(digits)?;
                                append_u64_decimal_guarded(output, digits);
                            }
                        }
                    }
                    TemplateArgument::GlobalAddress { ty, name, identity } => {
                        validate_global_address_identity(name, identity)?;
                        output.push('g');
                        encode_type(output, ty, &[], target, force_explicit_pascal)?;
                        output.push('$');
                        encode_address_identifier(output, name, target, force_explicit_pascal)?;
                    }
                    TemplateArgument::MemberAddress {
                        ty,
                        owner,
                        member,
                        identity,
                    } => {
                        validate_member_address_identity(owner, member, identity)?;
                        output.push('m');
                        encode_type(output, ty, &[], target, force_explicit_pascal)?;
                        output.push('$');
                        encode_address_identifier(output, owner, target, force_explicit_pascal)?;
                        output.push('$');
                        encode_address_identifier(output, member, target, force_explicit_pascal)?;
                    }
                }
            }
            output.push('%');
        }
        ScopeComponent::LocalScope {
            discriminator,
            function_scope,
            function_name,
            function_signature,
            class_name,
        } => {
            validate_decimal(discriminator, "local-scope discriminator")?;
            validate_identifier(class_name, "local class identifier")?;
            output.push_str(discriminator);
            output.push('@');
            for component in function_scope {
                encode_scope_component(output, component, target, force_explicit_pascal)?;
                output.push('@');
            }
            encode_symbol_name(output, function_name, target, force_explicit_pascal)?;
            output.push('$');
            encode_signature(output, function_signature, target, force_explicit_pascal)?;
            output.push('@');
            output.push_str(class_name);
        }
    }
    Ok(())
}

fn validate_global_address_identity(
    emitted_name: &ScopeComponent,
    identity: &crate::GlobalAddressIdentity,
) -> Result<(), EncodeError> {
    let crate::GlobalAddressIdentity::Known {
        qualified_target, ..
    } = identity
    else {
        return Ok(());
    };
    let Some(terminal) = qualified_target.last() else {
        return err("known global-address identity requires a qualified target");
    };
    if terminal != emitted_name {
        return err("global-address emitted name must match its known target identity");
    }
    Ok(())
}

fn validate_member_address_identity(
    emitted_owner: &ScopeComponent,
    emitted_member: &ScopeComponent,
    identity: &crate::MemberAddressIdentity,
) -> Result<(), EncodeError> {
    let crate::MemberAddressIdentity::Known { qualified_member } = identity else {
        return Ok(());
    };
    if qualified_member.last() != Some(emitted_member)
        || qualified_member.iter().rev().nth(1) != Some(emitted_owner)
    {
        return err("member-address emitted owner/member must match known qualified identity");
    }
    Ok(())
}

fn validate_unsupported_value_identity(
    compiler_kind: Option<i16>,
    identity: &crate::UnsupportedCompilerValueIdentity,
) -> Result<(), EncodeError> {
    match (compiler_kind, identity) {
        (Some(8), crate::UnsupportedCompilerValueIdentity::KnownWords { .. })
        | (_, crate::UnsupportedCompilerValueIdentity::UnknownFromMangledBytes) => Ok(()),
        (
            Some(kind),
            crate::UnsupportedCompilerValueIdentity::KnownRecursiveGraph { root, nodes },
        ) => validate_recursive_template_graph(kind, *root, nodes),
        _ => err("known unsupported-template identity does not match its compiler kind"),
    }
}

fn recursive_template_kind(kind: i16) -> bool {
    matches!(kind, 10..=19 | 31..=35 | 41..=42 | 50..=53)
}

fn template_node_payload_matches_kind(node: &crate::CompilerTemplateValueNode) -> bool {
    use crate::CompilerTemplateValueNodePayload as Payload;
    match (&node.payload, node.compiler_kind) {
        (Payload::Kind0, 0)
        | (Payload::PairWords { .. }, 1 | 3 | 8)
        | (Payload::SingleWord { .. }, 2 | 5) => true,
        (Payload::Recursive { .. }, kind) => recursive_template_kind(kind),
        (Payload::NeverEquivalent, kind) => {
            kind >= 0 && !matches!(kind, 0 | 1 | 2 | 3 | 5 | 8) && !recursive_template_kind(kind)
        }
        _ => false,
    }
}

fn validate_recursive_template_graph(
    compiler_kind: i16,
    root: u32,
    nodes: &[crate::CompilerTemplateValueNode],
) -> Result<(), EncodeError> {
    if !recursive_template_kind(compiler_kind) {
        return err("known recursive template graph requires a table-marked compiler kind");
    }
    let root = usize::try_from(root).map_err(|_| EncodeError {
        message: "recursive template graph root is outside the node arena".to_owned(),
    })?;
    if nodes.get(root).is_none() {
        return err("recursive template graph root is outside the node arena");
    }
    if nodes[root].compiler_kind != compiler_kind {
        return err("recursive template graph root kind does not match compiler_kind");
    }
    if nodes
        .iter()
        .any(|node| !template_node_payload_matches_kind(node))
    {
        return err("recursive template graph node payload does not match its compiler kind");
    }

    let mut colors = vec![0u8; nodes.len()];
    let mut stack = vec![(root, false)];
    while let Some((index, exiting)) = stack.pop() {
        if exiting {
            colors[index] = 2;
            continue;
        }
        match colors[index] {
            1 => return err("recursive template graph contains a reachable cycle"),
            2 => continue,
            _ => {}
        }
        colors[index] = 1;
        stack.push((index, true));
        if let crate::CompilerTemplateValueNodePayload::Recursive { next, child } =
            &nodes[index].payload
        {
            for linked in [next, child].into_iter().flatten() {
                let linked = usize::try_from(*linked).map_err(|_| EncodeError {
                    message: "recursive template graph link is outside the node arena".to_owned(),
                })?;
                if linked >= nodes.len() {
                    return err("recursive template graph link is outside the node arena");
                }
                stack.push((linked, false));
            }
        }
    }
    if colors.contains(&0) {
        return err("recursive template graph contains unreachable arena nodes");
    }
    Ok(())
}

fn recursive_template_graphs_equivalent(
    compiler_kind: i16,
    lhs_root: u32,
    lhs_nodes: &[crate::CompilerTemplateValueNode],
    rhs_root: u32,
    rhs_nodes: &[crate::CompilerTemplateValueNode],
) -> bool {
    use crate::CompilerTemplateValueNodePayload as Payload;

    if validate_recursive_template_graph(compiler_kind, lhs_root, lhs_nodes).is_err()
        || validate_recursive_template_graph(compiler_kind, rhs_root, rhs_nodes).is_err()
    {
        return false;
    }
    let mut stack = vec![(lhs_root as usize, rhs_root as usize)];
    let mut visited = HashSet::new();
    while let Some((lhs_index, rhs_index)) = stack.pop() {
        if !visited.insert((lhs_index, rhs_index)) {
            continue;
        }
        let lhs = &lhs_nodes[lhs_index];
        let rhs = &rhs_nodes[rhs_index];
        if lhs.compiler_kind != rhs.compiler_kind {
            return false;
        }
        match (&lhs.payload, &rhs.payload) {
            (Payload::Kind0, Payload::Kind0) => {}
            (
                Payload::PairWords {
                    payload_low: lhs_low,
                    payload_high: lhs_high,
                },
                Payload::PairWords {
                    payload_low: rhs_low,
                    payload_high: rhs_high,
                },
            ) if lhs_low == rhs_low && lhs_high == rhs_high => {}
            (
                Payload::SingleWord {
                    payload_low: lhs_low,
                },
                Payload::SingleWord {
                    payload_low: rhs_low,
                },
            ) if lhs_low == rhs_low => {}
            (
                Payload::Recursive {
                    next: lhs_next,
                    child: lhs_child,
                },
                Payload::Recursive {
                    next: rhs_next,
                    child: rhs_child,
                },
            ) => {
                match (lhs_child, rhs_child) {
                    (None, None) => {}
                    (Some(lhs), Some(rhs)) => stack.push((*lhs as usize, *rhs as usize)),
                    _ => return false,
                }
                // The BCC32 loop rejects a null node at entry, so even two
                // null next links compare unequal.
                let (Some(lhs), Some(rhs)) = (lhs_next, rhs_next) else {
                    return false;
                };
                stack.push((*lhs as usize, *rhs as usize));
            }
            _ => return false,
        }
    }
    true
}

fn encode_address_identifier(
    output: &mut MangleBuffer,
    component: &ScopeComponent,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    match component {
        ScopeComponent::EmptyIdentifier => Ok(()),
        ScopeComponent::Identifier { name } => {
            validate_identifier(name, "address identifier")?;
            output.push_str(name);
            Ok(())
        }
        ScopeComponent::CompilerGeneratedIdentifier { name } => {
            validate_compiler_identifier(name)?;
            output.push_str(name);
            Ok(())
        }
        ScopeComponent::Template { .. } => {
            encode_scope_component(output, component, target, force_explicit_pascal)
        }
        ScopeComponent::GlobalNamespace | ScopeComponent::LocalScope { .. } => {
            err("BCC32 address template arguments cannot use namespace/local-scope placeholders")
        }
    }
}

fn validate_identifier(value: &str, field: &str) -> Result<(), EncodeError> {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return err(format!("{field} must not be empty"));
    };
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return err(format!(
            "{field} must be an ASCII C++ identifier without mangling delimiters"
        ));
    }
    Ok(())
}

fn validate_compiler_identifier(value: &str) -> Result<(), EncodeError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'@' && byte != b'%')
    {
        return err("compiler-generated identifier contains an invalid delimiter or byte");
    }
    if value.as_bytes()[0].is_ascii_digit()
        || value.contains("$q")
        || value.starts_with("$b")
        || value.starts_with("$o")
        || value.starts_with("$xt$")
        || value.starts_with("$xp$")
        || value.starts_with("$vc")
        || value.starts_with("$cf$")
    {
        return err("compiler-generated identifier collides with reserved mangling grammar");
    }
    Ok(())
}

fn exception_tag(tag: ExceptionHelperTag) -> &'static str {
    match tag {
        ExceptionHelperTag::Fl => "FL",
        ExceptionHelperTag::Ch => "CH",
        ExceptionHelperTag::Catch => "Catch",
        ExceptionHelperTag::Dc => "DC",
        ExceptionHelperTag::Tl => "TL",
        ExceptionHelperTag::Ect => "ECT",
    }
}

fn reverse_base26(mut value: u32) -> String {
    let mut output = String::new();
    loop {
        output.push(char::from(
            b'A' + u8::try_from(value % 26).expect("digit fits"),
        ));
        value /= 26;
        if value == 0 {
            return output;
        }
    }
}

fn validate_decimal(value: &str, field: &str) -> Result<(), EncodeError> {
    let parsed = value.parse::<u64>().map_err(|_| EncodeError {
        message: format!("{field} must be canonical unsigned decimal"),
    })?;
    if parsed.to_string() != value {
        return err(format!("{field} must be canonical unsigned decimal"));
    }
    Ok(())
}

fn validate_integral(value: &str, _ty: &Type) -> Result<(), EncodeError> {
    // BCC32 stores this argument in a 32-bit field and formats that field as a
    // signed decimal even when the declared template parameter is unsigned.
    // Controlled `UnsignedBoundary<4294967295U>` therefore emits `$iui$-1`.
    let canonical = value
        .parse::<i32>()
        .map(|number| number.to_string())
        .map_err(|_| EncodeError {
            message: "BCC32 `$i` values must fit its signed 32-bit emitted field".to_owned(),
        })?;
    if canonical != value {
        return err(
            "BCC32 `$i` values must be canonical decimal without a plus sign or leading zeroes",
        );
    }
    Ok(())
}

fn validate_wide_integral_digits(value: &str) -> Result<(), EncodeError> {
    if value.is_empty() {
        return err("BCC32 `$j` empty digits have exact raw-zero identity; use producer_known_raw");
    }
    let parsed = value.parse::<u64>().map_err(|_| EncodeError {
        message: "BCC32 `$j` emitted digits must fit an unsigned 64-bit magnitude".to_owned(),
    })?;
    if parsed == 0 || parsed.to_string() != value || value.ends_with('0') {
        return err(
            "BCC32 `$j` unknown-raw digits must be nonempty canonical unsigned decimal without a trailing zero",
        );
    }
    Ok(())
}

fn encode_cv(output: &mut MangleBuffer, qualifiers: CvQualifiers) {
    if qualifiers.is_const {
        output.push('x');
    }
    if qualifiers.is_volatile {
        output.push('w');
    }
}

fn encode_calling_convention(
    output: &mut MangleBuffer,
    convention: CallingConvention,
    save: bool,
    target: EncoderTarget,
    force_explicit_pascal: bool,
) -> Result<(), EncodeError> {
    if save {
        if target == EncoderTarget::Bcc16 && convention == CallingConvention::Cdecl {
            output.push_str("qg");
            return Ok(());
        }
        return err("__saveregs is emitted only as qg by the controlled BCC16 target");
    }
    if convention != CallingConvention::Cdecl
        && (convention != CallingConvention::Pascal || force_explicit_pascal)
    {
        output.push('q');
        output.push(match convention {
            CallingConvention::Cdecl => unreachable!(),
            CallingConvention::Pascal => 'p',
            CallingConvention::Fastcall => 'r',
            CallingConvention::Fortran => 'f',
            CallingConvention::Stdcall => 's',
            CallingConvention::Interrupt if target == EncoderTarget::Bcc16 => 'i',
            CallingConvention::Syscall | CallingConvention::Interrupt => {
                return err(
                    "calling convention is not emitted by the selected controlled compiler target",
                );
            }
        });
    }
    Ok(())
}

fn encode_backref(output: &mut MangleBuffer, index: usize) -> Result<(), EncodeError> {
    output.push('t');
    output.push(if index <= 9 {
        char::from(
            b'0' + u8::try_from(index).map_err(|_| EncodeError {
                message: "back-reference overflow".to_owned(),
            })?,
        )
    } else if index <= 35 {
        char::from(
            b'a' + u8::try_from(index - 10).map_err(|_| EncodeError {
                message: "back-reference overflow".to_owned(),
            })?,
        )
    } else {
        return err("back-reference index exceeds BCC32 single-byte range");
    });
    Ok(())
}

fn operator_token(operator: Operator) -> &'static str {
    match operator {
        Operator::Add => "add",
        Operator::AddressOf => "adr",
        Operator::BitAnd => "and",
        Operator::Assign => "asg",
        Operator::LogicalAnd => "land",
        Operator::LogicalOr => "lor",
        Operator::Call => "call",
        Operator::FunctionCall => "fnc",
        Operator::Comma => "coma",
        Operator::Complement => "cmp",
        Operator::Decrement => "dec",
        Operator::Delete => "dele",
        Operator::Divide => "div",
        Operator::Equal => "eql",
        Operator::GreaterEqual => "geq",
        Operator::Greater => "gtr",
        Operator::Increment => "inc",
        Operator::Dereference => "ind",
        Operator::LessEqual => "leq",
        Operator::ShiftLeft => "lsh",
        Operator::Less => "lss",
        Operator::Modulo => "mod",
        Operator::Multiply => "mul",
        Operator::NotEqual => "neq",
        Operator::New => "new",
        Operator::LogicalNot => "not",
        Operator::BitOr => "or",
        Operator::AndAssign => "rand",
        Operator::DivideAssign => "rdiv",
        Operator::ShiftLeftAssign => "rlsh",
        Operator::SubtractAssign => "rmin",
        Operator::ModuloAssign => "rmod",
        Operator::MultiplyAssign => "rmul",
        Operator::OrAssign => "ror",
        Operator::AddAssign => "rplu",
        Operator::ShiftRightAssign => "rrsh",
        Operator::ShiftRight => "rsh",
        Operator::XorAssign => "rxor",
        Operator::Subtract => "sub",
        Operator::Subscript => "subs",
        Operator::BitXor => "xor",
        Operator::Arrow => "arow",
        Operator::ArrowMember => "arwm",
        Operator::NewArray => "nwa",
        Operator::DeleteArray => "dla",
    }
}

fn err<T>(message: impl Into<String>) -> Result<T, EncodeError> {
    Err(EncodeError {
        message: message.into(),
    })
}

#[cfg(test)]
mod hidden_equality_tests {
    use super::canonical_backref_equivalent;
    use crate::Type;

    #[test]
    fn internal_kind_1c_known_state_matches_only_when_enabled_and_equal() {
        let known = Type::InternalIdentityValue {
            identity_value: 0x1234,
            comparison_enabled: true,
            producer_key: None,
        };
        let same = known.clone();
        let different = Type::InternalIdentityValue {
            identity_value: 0x5678,
            comparison_enabled: true,
            producer_key: None,
        };
        let disabled = Type::InternalIdentityValue {
            identity_value: 0x1234,
            comparison_enabled: false,
            producer_key: None,
        };
        assert!(canonical_backref_equivalent(&known, &same));
        assert!(!canonical_backref_equivalent(&known, &different));
        assert!(!canonical_backref_equivalent(&known, &disabled));

        let same_node_disabled_lhs = Type::InternalIdentityValue {
            identity_value: 0x1234,
            comparison_enabled: false,
            producer_key: Some(7),
        };
        let same_node_disabled_rhs = Type::InternalIdentityValue {
            identity_value: 0x5678,
            comparison_enabled: false,
            producer_key: Some(7),
        };
        let different_node_disabled = Type::InternalIdentityValue {
            identity_value: 0x1234,
            comparison_enabled: false,
            producer_key: Some(8),
        };
        assert!(canonical_backref_equivalent(
            &same_node_disabled_lhs,
            &same_node_disabled_rhs
        ));
        assert!(!canonical_backref_equivalent(
            &same_node_disabled_lhs,
            &different_node_disabled
        ));
    }
}
