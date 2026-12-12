use crate::{BorlandSymbol, CallingConvention, EncodeError, encode};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkerEmissionFormat {
    Textual,
    OmfLengthPrefixed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LinkerScopeState {
    #[default]
    Absent,
    ExemptMarker,
    Ordinary,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LinkerIdentifierKind {
    #[default]
    Ordinary,
    /// Empty or decimal compiler slot emitted through the identifier helper.
    CompilerSlot,
    VirtualThunk,
    TypedDescriptor,
    Template,
}

/// Compiler state consumed by cleaned BCC32 `shouldUseEncodedLinkerName`,
/// `emitTextualLinkerName`, and `emitLengthPrefixedLinkerName`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinkerSymbolContext {
    pub flags: u32,
    pub symbol_class: u8,
    pub emission_mode: u8,
    pub is_function: bool,
    pub calling_convention: CallingConvention,
    pub scope: LinkerScopeState,
    pub identifier_kind: LinkerIdentifierKind,
    pub is_special_unprefixed_symbol: bool,
    /// Used only by textual symbol class 4.
    pub symbol_address: u32,
    /// Compiler parameter-list nodes carrying flag `0x80` are skipped by the
    /// mangled signature but still counted by the alternate linker alias.
    pub hidden_skipped_parameter_nodes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkerCompilerOptions {
    pub enable_cpp_linker_names: bool,
    pub prefix_legacy_names_with_underscore: bool,
    /// OMF ordinary mode uses the ordinary encoded name. Alternate mode uses
    /// the separately supplied alias from `mangleBuildLinkerNameWithParameterBytes`.
    pub use_ordinary_linker_name_mode: bool,
}

impl Default for LinkerCompilerOptions {
    fn default() -> Self {
        Self {
            enable_cpp_linker_names: true,
            prefix_legacy_names_with_underscore: true,
            use_ordinary_linker_name_mode: true,
        }
    }
}

/// Emits the exact byte stream produced by the recovered textual or OMF name
/// emitter. For OMF output, byte zero is the one-byte name length.
///
/// `encoded_name` is the semantic C++ result available to
/// `mangleBuildLinkerName`. The builder may independently choose the raw
/// spelling. When OMF alternate mode selects the builder's raw branch, the
/// alias is derived from `raw_spelling`, the structured function's visible
/// parameter nodes, explicitly retained skipped compiler nodes, and the
/// underscore compiler option exactly as BCC32 does; it is never caller supplied
/// independently.
///
/// # Errors
///
/// Returns an error when a raw spelling or semantic symbol is invalid, or the
/// resulting OMF name exceeds its one-byte length field.
pub fn emit_bcc32_linker_name(
    raw_spelling: &str,
    encoded_name: &BorlandSymbol,
    symbol: LinkerSymbolContext,
    options: LinkerCompilerOptions,
    format: LinkerEmissionFormat,
) -> Result<Vec<u8>, EncodeError> {
    let identifier_kind = validate_mangle_encode_symbol_product(encoded_name)?;
    if symbol.identifier_kind != identifier_kind {
        return Err(EncodeError {
            message: "linker identifier kind disagrees with the symbol AST".to_owned(),
        });
    }
    validate_raw_spelling(raw_spelling, identifier_kind)?;
    validate_same_symbol_inputs(raw_spelling, encoded_name, symbol, identifier_kind)?;
    // The raw and semantic spellings are two views of one BCC symbol. Validate
    // the `mangleEncodeSymbol` product even when this emission context selects
    // the raw spelling, so an impossible AST cannot hide behind that branch.
    let semantic_name = encode(encoded_name)?;
    let use_builder = should_use_linker_name_builder(symbol, options);
    let builder_uses_semantic = use_builder && builder_uses_semantic_name(symbol, options);
    let selected = if !use_builder {
        raw_spelling.to_owned()
    } else if builder_uses_semantic {
        semantic_name
    } else if format == LinkerEmissionFormat::OmfLengthPrefixed
        && !options.use_ordinary_linker_name_mode
    {
        build_raw_alternate_alias(
            raw_spelling,
            encoded_name,
            symbol.hidden_skipped_parameter_nodes,
            options,
        )?
    } else {
        raw_spelling.to_owned()
    };
    let selected = truncate_raw_selected_name(&selected);
    match format {
        LinkerEmissionFormat::Textual => Ok(emit_textual(selected, use_builder, symbol, options)),
        LinkerEmissionFormat::OmfLengthPrefixed => emit_omf(selected, use_builder, symbol, options),
    }
}

fn build_raw_alternate_alias(
    raw_spelling: &str,
    encoded_name: &BorlandSymbol,
    hidden_skipped_parameter_nodes: u32,
    options: LinkerCompilerOptions,
) -> Result<String, EncodeError> {
    let BorlandSymbol::Decorated(decorated) = encoded_name else {
        return Err(EncodeError {
            message: "raw alternate alias requires a structured function symbol".to_owned(),
        });
    };
    let crate::SymbolEntity::Function(signature) = &decorated.entity else {
        return Err(EncodeError {
            message: "raw alternate alias requires a structured function signature".to_owned(),
        });
    };
    let parameter_node_count = signature
        .parameters
        .iter()
        .fold(hidden_skipped_parameter_nodes, |count, _| {
            count.wrapping_add(1)
        });
    let mut alias = String::new();
    if options.prefix_legacy_names_with_underscore {
        alias.push('_');
    }
    alias.push_str(raw_spelling);
    alias.push('@');
    alias.push_str(&crate::encode::format_bcc32_decimal_u32(
        parameter_node_count.wrapping_mul(4),
    ));
    Ok(alias)
}

fn validate_same_symbol_inputs(
    raw_spelling: &str,
    encoded_name: &BorlandSymbol,
    context: LinkerSymbolContext,
    identifier_kind: LinkerIdentifierKind,
) -> Result<(), EncodeError> {
    if let BorlandSymbol::UnscopedAtIdentifier { identifier } = encoded_name
        && identifier != raw_spelling
    {
        return Err(EncodeError {
            message: "raw linker spelling does not match the encoded symbol identifier".to_owned(),
        });
    }
    if matches!(encoded_name, BorlandSymbol::UnscopedAtIdentifier { .. }) {
        if context.is_function {
            return Err(EncodeError {
                message: "unscoped @identifier semantic input must describe data, not a function"
                    .to_owned(),
            });
        }
        if context.scope != LinkerScopeState::Absent {
            return Err(EncodeError {
                message: "unscoped @identifier semantic input cannot carry a linker scope"
                    .to_owned(),
            });
        }
    }
    let BorlandSymbol::Decorated(decorated) = encoded_name else {
        return Ok(());
    };

    // `mangleEncodeSymbol` (0x00471f90) always emits a non-null
    // `symbol->scope` before ordinary data/function naming. Class 0x0e and
    // flag 0x200 may additionally encode an owner-derived scope, so a scoped
    // AST does not prove that the tested pointer was non-null on those paths;
    // the converse remains provable. Descriptor/thunk dispatch ignores the
    // ordinary scope chain entirely.
    if matches!(
        decorated.entity,
        crate::SymbolEntity::Data | crate::SymbolEntity::Function(_)
    ) {
        let ast_has_scope = !decorated.scope.is_empty();
        let context_has_scope = context.scope != LinkerScopeState::Absent;
        let owner_derived_scope = context.symbol_class == 0x0e || context.flags & 0x200 != 0;
        if context_has_scope && !ast_has_scope
            || (!owner_derived_scope && ast_has_scope != context_has_scope)
        {
            return Err(EncodeError {
                message: "linker context scope presence disagrees with the symbol AST".to_owned(),
            });
        }
    }

    match (&decorated.name, identifier_kind) {
        (
            crate::SymbolName::Identifier { name }
            | crate::SymbolName::CompilerGeneratedIdentifier { name },
            LinkerIdentifierKind::Ordinary,
        ) if name != raw_spelling => {
            return Err(EncodeError {
                message: "raw linker spelling does not match the encoded symbol identifier"
                    .to_owned(),
            });
        }
        (
            crate::SymbolName::AnonymousCompilerSlot { index, .. },
            LinkerIdentifierKind::CompilerSlot,
        ) => {
            let expected = index.map(|index| index.to_string()).unwrap_or_default();
            if raw_spelling != expected {
                return Err(EncodeError {
                    message: "raw linker spelling does not match the compiler slot identifier"
                        .to_owned(),
                });
            }
        }
        _ => {}
    }

    let (ast_is_function, ast_calling_convention) = match &decorated.entity {
        crate::SymbolEntity::Function(signature) => (true, Some(signature.calling_convention)),
        crate::SymbolEntity::VirtualThunk {
            calling_convention, ..
        } => (true, Some(*calling_convention)),
        crate::SymbolEntity::TypedDescriptor { described_type, .. } => {
            if let crate::Type::Function {
                calling_convention, ..
            } = described_type
            {
                (true, Some(*calling_convention))
            } else {
                (false, None)
            }
        }
        crate::SymbolEntity::Data
        | crate::SymbolEntity::EmptyPrefixWrapper { .. }
        | crate::SymbolEntity::TemplateStaticDataHelper { .. }
        | crate::SymbolEntity::AnonymousCompilerSlot { .. } => (false, None),
    };
    if context.is_function != ast_is_function {
        return Err(EncodeError {
            message: "linker context function classification disagrees with the symbol AST"
                .to_owned(),
        });
    }
    if let Some(ast_calling_convention) = ast_calling_convention
        && context.calling_convention != ast_calling_convention
    {
        return Err(EncodeError {
            message: "linker context calling convention disagrees with the function AST".to_owned(),
        });
    }
    Ok(())
}

/// Validates the exact semantic product domain of cleaned BCC32
/// `mangleEncodeSymbol` (`0x00471f90`).  Keep this shared with generated-name
/// wrappers whose producer calls `mangleBuildLinkerName`; otherwise separately
/// produced helper entities can be smuggled through a nested AST.
pub(crate) fn validate_mangle_encode_symbol_product(
    encoded_name: &BorlandSymbol,
) -> Result<LinkerIdentifierKind, EncodeError> {
    let BorlandSymbol::Decorated(decorated) = encoded_name else {
        return match encoded_name {
            BorlandSymbol::UnscopedAtIdentifier { .. } => Ok(LinkerIdentifierKind::Ordinary),
            BorlandSymbol::Undecorated { .. }
            | BorlandSymbol::RawExceptionHelperIdentifier { .. }
            | BorlandSymbol::LegacyLinkerName { .. }
            | BorlandSymbol::AddressDerivedLinkerLabel { .. }
            | BorlandSymbol::CurrentFunctionSerialLinkerName { .. }
            | BorlandSymbol::CompilerShortened { .. }
            | BorlandSymbol::FrontendTruncated { .. } => Err(EncodeError {
                message: "linker semantic input is not a mangleEncodeSymbol product".to_owned(),
            }),
            BorlandSymbol::Decorated(_) => unreachable!(),
        };
    };
    match &decorated.entity {
        crate::SymbolEntity::EmptyPrefixWrapper { .. }
        | crate::SymbolEntity::TemplateStaticDataHelper { .. }
        | crate::SymbolEntity::AnonymousCompilerSlot { .. } => {
            return Err(EncodeError {
                message: "linker semantic input requires a separate upstream name producer"
                    .to_owned(),
            });
        }
        crate::SymbolEntity::TypedDescriptor { .. } => {
            return Ok(LinkerIdentifierKind::TypedDescriptor);
        }
        crate::SymbolEntity::VirtualThunk { .. } => {
            return Ok(LinkerIdentifierKind::VirtualThunk);
        }
        crate::SymbolEntity::Data | crate::SymbolEntity::Function(_) => {}
    }
    Ok(match &decorated.name {
        crate::SymbolName::AnonymousCompilerSlot { .. } => LinkerIdentifierKind::CompilerSlot,
        crate::SymbolName::Template { .. } => LinkerIdentifierKind::Template,
        _ => LinkerIdentifierKind::Ordinary,
    })
}

fn should_use_linker_name_builder(
    symbol: LinkerSymbolContext,
    options: LinkerCompilerOptions,
) -> bool {
    if symbol.symbol_class == 0x10 {
        return false;
    }
    if !options.enable_cpp_linker_names {
        return symbol.is_function && symbol.calling_convention == CallingConvention::Stdcall;
    }
    if symbol.symbol_class == 0x0e || symbol.flags & (0x200 | 0x4000) != 0 {
        return true;
    }
    if symbol.is_function
        && (matches!(symbol.emission_mode, 0 | 2)
            || symbol.calling_convention == CallingConvention::Stdcall)
    {
        return true;
    }
    if symbol.scope != LinkerScopeState::Absent
        && (symbol.scope == LinkerScopeState::ExemptMarker
            || !symbol.is_function
            || symbol.emission_mode != 1)
    {
        return true;
    }
    matches!(
        symbol.identifier_kind,
        LinkerIdentifierKind::VirtualThunk
            | LinkerIdentifierKind::TypedDescriptor
            | LinkerIdentifierKind::Template
    )
}

fn builder_uses_semantic_name(symbol: LinkerSymbolContext, options: LinkerCompilerOptions) -> bool {
    options.enable_cpp_linker_names
        && (symbol.symbol_class == 0x0e
            || !symbol.is_function
            || symbol.calling_convention != CallingConvention::Stdcall
            || matches!(symbol.emission_mode, 0 | 2))
}

fn emit_textual(
    mut name: Vec<u8>,
    use_builder: bool,
    symbol: LinkerSymbolContext,
    options: LinkerCompilerOptions,
) -> Vec<u8> {
    let mut output = Vec::new();
    if symbol.flags & 0x4000 != 0 {
        output.push(b'@');
    }
    if symbol.is_special_unprefixed_symbol {
        output.extend(name);
        return output;
    }
    if symbol.symbol_class == 4 {
        output.push(b'$');
        append_address_digits(&mut output, symbol.symbol_address);
        return output;
    }
    if symbol.flags & 0x400 != 0 && symbol.flags & 0x4000 == 0 {
        name.make_ascii_lowercase();
        output.extend(name);
        return output;
    }
    if !use_builder
        && symbol.is_function
        && symbol.calling_convention == CallingConvention::Fastcall
    {
        prepend_adjusted(&mut output, b'@', &mut name);
    } else if !use_builder
        && symbol.flags & (0x1000_0000 | 0x8000) == 0
        && options.prefix_legacy_names_with_underscore
    {
        prepend_adjusted(&mut output, b'_', &mut name);
    } else {
        output.extend(name);
    }
    output
}

fn emit_omf(
    mut name: Vec<u8>,
    use_builder: bool,
    symbol: LinkerSymbolContext,
    options: LinkerCompilerOptions,
) -> Result<Vec<u8>, EncodeError> {
    let bypass = matches!(symbol.symbol_class, 3 | 0x11);
    if !bypass && symbol.flags & 0x400 != 0 {
        name.make_ascii_lowercase();
    } else if !bypass
        && !use_builder
        && symbol.is_function
        && symbol.calling_convention == CallingConvention::Fastcall
    {
        adjust_for_prefix(&mut name);
        name.insert(0, b'@');
    } else if !bypass
        && !use_builder
        && symbol.flags & 0x1000_0000 == 0
        && symbol.symbol_class != 0x15
        && options.use_ordinary_linker_name_mode
        && options.prefix_legacy_names_with_underscore
    {
        adjust_for_prefix(&mut name);
        name.insert(0, b'_');
    }
    let length = u8::try_from(name.len()).map_err(|_| EncodeError {
        message: "OMF linker name exceeds its one-byte length field".to_owned(),
    })?;
    let mut output = Vec::with_capacity(name.len() + 1);
    output.push(length);
    output.extend(name);
    Ok(output)
}

fn truncate_raw_selected_name(name: &str) -> Vec<u8> {
    name.as_bytes()[..name.len().min(255)].to_vec()
}

fn prepend_adjusted(output: &mut Vec<u8>, prefix: u8, name: &mut Vec<u8>) {
    adjust_for_prefix(name);
    output.push(prefix);
    output.append(name);
}

fn adjust_for_prefix(name: &mut Vec<u8>) {
    if name.len() == 255 {
        name.truncate(254);
    }
}

fn append_address_digits(output: &mut Vec<u8>, mut address: u32) {
    for _ in 0..8 {
        output.push(b'a' + u8::try_from(address & 0x0f).expect("nibble fits"));
        address >>= 4;
    }
}

fn validate_raw_spelling(
    value: &str,
    identifier_kind: LinkerIdentifierKind,
) -> Result<(), EncodeError> {
    if !value.is_ascii() || value.as_bytes().contains(&0) {
        return Err(EncodeError {
            message: "linker source spelling must be ASCII without NUL".to_owned(),
        });
    }
    if value.is_empty() && identifier_kind == LinkerIdentifierKind::Ordinary {
        return Err(EncodeError {
            message: "ordinary linker source spelling must be nonempty".to_owned(),
        });
    }
    Ok(())
}
