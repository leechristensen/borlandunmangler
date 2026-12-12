use crate::{
    BorlandSymbol, CallingConvention, ClosureFlavor, CvQualifiers, DecoratedSymbol,
    ExceptionHelperTag, FunctionSignature, IndirectionFamily, Operator, ParseError, ParseErrorKind,
    PrimitiveType, ScopeComponent, Signedness, StaticDataHelperFlavor, SymbolEntity, SymbolName,
    TemplateArgument, Type,
};

// Recursive grammar productions need a host-side guard independent of the
// compiler's emitted-name bound. Simple pointer/reference chains are peeled
// iteratively and therefore have a separate, larger semantic guard.
const MAX_RECURSIVE_DEPTH: usize = 128;
const MAX_INDIRECTION_DEPTH: usize = 512;

#[allow(clippy::too_many_lines)]
pub(crate) fn parse(input: &str) -> Result<BorlandSymbol, ParseError> {
    parse_inner(input)
}

thread_local! {
    static ILINK_MAP_QUIRK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn ilink_map_quirk() -> bool {
    ILINK_MAP_QUIRK.with(std::cell::Cell::get)
}

/// Parses the way ilink32's MAP-file demangler reads a name: after a
/// length-prefixed type name that contains `@` (a qualified or template name)
/// it skips the next mangled byte, so a following `p` loses its pointer, an `r`
/// its reference, a `u` its `unsigned`, and a lone `i` disappears.
pub(crate) fn parse_ilink_map(input: &str) -> Result<BorlandSymbol, ParseError> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ILINK_MAP_QUIRK.with(|flag| flag.set(false));
        }
    }
    ILINK_MAP_QUIRK.with(|flag| flag.set(true));
    let _reset = Reset;
    parse_inner(input)
}

#[allow(clippy::too_many_lines)]
fn parse_inner(input: &str) -> Result<BorlandSymbol, ParseError> {
    if !input.is_ascii() {
        return Err(ParseError {
            offset: 0,
            kind: ParseErrorKind::NonAscii,
        });
    }
    if let Some((tag, serial, identifier)) = parse_raw_exception_helper(input) {
        return Ok(BorlandSymbol::RawExceptionHelperIdentifier {
            tag,
            serial,
            identifier: identifier.to_owned(),
            provenance: crate::RawExceptionHelperProvenance::CompilerShape,
        });
    }
    if !input.starts_with('@') {
        return Ok(BorlandSymbol::Undecorated {
            text: input.to_owned(),
        });
    }
    if input.len() == 255 {
        let digest = &input[251..];
        if !digest.bytes().all(|byte| {
            b"zyxwvutsrqponmlkjihgfedcba0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_".contains(&byte)
        }) {
            return Err(ParseError {
                offset: 251,
                kind: ParseErrorKind::InvalidNumber,
            });
        }
        return Ok(BorlandSymbol::CompilerShortened {
            retained_prefix: input[..251].to_owned(),
            digest: digest.to_owned(),
            provenance: crate::ShortenedNameProvenance::DigestShape,
        });
    }
    if !input[1..].contains(['@', '$', '%']) {
        let identifier = &input[1..];
        let mut bytes = identifier.bytes();
        if bytes.next().is_some_and(|first| {
            (first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }) {
            return Ok(BorlandSymbol::UnscopedAtIdentifier {
                identifier: identifier.to_owned(),
            });
        }
        return Err(ParseError {
            offset: 1,
            kind: ParseErrorKind::UnexpectedByte {
                byte: input.as_bytes().get(1).copied().unwrap_or(0),
            },
        });
    }
    if has_legacy_uppercase_grammar(input) {
        let mut parsed = parse(&input.to_ascii_lowercase())?;
        if let BorlandSymbol::Decorated(symbol) = &mut parsed {
            symbol.legacy_uppercase = true;
        }
        return Ok(parsed);
    }
    if let Some((encoded, flavor)) = input
        .strip_prefix("@$xt$")
        .map(|encoded| (encoded, crate::DescriptorFlavor::Type))
        .or_else(|| {
            input
                .strip_prefix("@$xp$")
                .map(|encoded| (encoded, crate::DescriptorFlavor::Published))
        })
    {
        let mut parser = Parser::new(encoded, 5);
        parser.allow_direct_local_type = true;
        let parsed_type = parser.parse_type(0, &[])?;
        parser.finish()?;
        let (qualifiers, described_type) = match parsed_type {
            Type::Qualified { qualifiers, ty } => (qualifiers, *ty),
            ty => (CvQualifiers::default(), ty),
        };
        return Ok(BorlandSymbol::Decorated(DecoratedSymbol {
            legacy_uppercase: false,
            scope: Vec::new(),
            name_discriminator: None,
            name: SymbolName::TypedDescriptor,
            entity: SymbolEntity::TypedDescriptor {
                described_type,
                qualifiers,
                flavor,
            },
        }));
    }
    if let Some(payload) = input.strip_prefix("@$vc") {
        let Some((&version, payload)) = payload.as_bytes().split_first() else {
            return Err(ParseError {
                offset: 5,
                kind: ParseErrorKind::UnexpectedEnd,
            });
        };
        if !matches!(version, b'1' | b'2') || !payload.starts_with(b"$") {
            return Err(ParseError {
                offset: 5,
                kind: ParseErrorKind::UnexpectedByte { byte: version },
            });
        }
        let payload = std::str::from_utf8(&payload[1..]).expect("ASCII checked above");
        let components = payload.split('$').collect::<Vec<_>>();
        if components.len() != 4 || !components[3].is_empty() {
            return Err(ParseError {
                offset: 6,
                kind: ParseErrorKind::UnexpectedEnd,
            });
        }
        let first = components[0].as_bytes();
        if first.len() < 2 || !first[0].is_ascii_uppercase() {
            return Err(ParseError {
                offset: 6,
                kind: ParseErrorKind::UnexpectedByte {
                    byte: first.first().copied().unwrap_or(0),
                },
            });
        }
        let parse_hex = |value: &str, offset| {
            let (negative, digits) = value
                .strip_prefix('N')
                .map_or((false, value), |digits| (true, digits));
            if digits.is_empty()
                || digits.len() > 4
                || !digits
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
                || (digits.len() > 1 && digits.starts_with('0'))
                || (negative && digits == "0")
            {
                return Err(ParseError {
                    offset,
                    kind: ParseErrorKind::InvalidNumber,
                });
            }
            let magnitude = i32::from_str_radix(digits, 16).map_err(|_| ParseError {
                offset,
                kind: ParseErrorKind::InvalidNumber,
            })?;
            Ok::<_, ParseError>(if negative { -magnitude } else { magnitude })
        };
        return Ok(BorlandSymbol::Decorated(DecoratedSymbol {
            legacy_uppercase: false,
            scope: Vec::new(),
            name_discriminator: None,
            name: SymbolName::VirtualThunk,
            entity: SymbolEntity::VirtualThunk {
                format_version: version - b'0',
                calling_convention: match first[0] {
                    b'B' => CallingConvention::Cdecl,
                    b'C' => CallingConvention::Pascal,
                    b'D' => CallingConvention::Fastcall,
                    b'E' => CallingConvention::Fortran,
                    b'F' => CallingConvention::Stdcall,
                    byte => {
                        return Err(ParseError {
                            offset: 6,
                            kind: ParseErrorKind::UnexpectedByte { byte },
                        });
                    }
                },
                owner_adjustment: parse_hex(&components[0][1..], 7)?,
                symbol_adjustment: parse_hex(components[1], 7 + components[0].len())?,
                parameter_adjustment: parse_hex(
                    components[2],
                    8 + components[0].len() + components[1].len(),
                )?,
            },
        }));
    }
    if let Some(symbol) = parse_local_symbol(input)? {
        return Ok(symbol);
    }

    let body = &input[1..];
    let delimiter = signature_delimiter(body);
    let (qualified, signature) = delimiter.map_or((body, None), |index| {
        (&body[..index], Some(&body[index + 1..]))
    });
    let raw_components = split_scopes(qualified, 1)?;
    if raw_components.is_empty() {
        return Err(ParseError {
            offset: 1,
            kind: ParseErrorKind::UnexpectedEnd,
        });
    }
    let (raw_name, raw_scope) = raw_components.split_last().expect("checked nonempty");
    let mut scope = raw_scope
        .iter()
        .map(|component| parse_scope_component(component, input_offset(input, component), 0))
        .collect::<Result<Vec<_>, _>>()?;
    let (name_discriminator, mut name) =
        parse_symbol_name(raw_name, &scope, input_offset(input, raw_name))?;
    let mut entity = if let Some(encoded) = signature {
        // TDUMP's symbol classifier treats these compiler-generated virtual
        // table slots as data attached to an anonymous numeric component.
        // The suffix records the slot flavor; it is not a function type.
        if matches!(name, SymbolName::AnonymousCompilerSlot { .. })
            && matches!(encoded, "vsn" | "vsf")
        {
            if let SymbolName::AnonymousCompilerSlot { provenance, .. } = &mut name {
                *provenance = crate::CompilerSlotProvenance::CompilerGenerated;
            }
            SymbolEntity::AnonymousCompilerSlot {
                flavor: if encoded == "vsn" {
                    crate::CompilerSlotFlavor::Vsn
                } else {
                    crate::CompilerSlotFlavor::Vsf
                },
            }
        } else {
            SymbolEntity::Function(parse_function_signature(
                encoded,
                input.len() - encoded.len(),
            )?)
        }
    } else {
        SymbolEntity::Data
    };
    if matches!(scope.first(), Some(ScopeComponent::GlobalNamespace))
        && matches!(scope.get(1), Some(ScopeComponent::CompilerGeneratedIdentifier { name }) if name == "$cf$")
    {
        scope.drain(..2);
        entity = SymbolEntity::TemplateStaticDataHelper {
            flavor: StaticDataHelperFlavor::Cf,
            wrapped: Box::new(entity),
        };
    } else if let Some(ScopeComponent::CompilerGeneratedIdentifier { name }) = scope.first()
        && let Some(flavor) = parse_exception_helper_prefix(name)
    {
        scope.remove(0);
        entity = SymbolEntity::TemplateStaticDataHelper {
            flavor,
            wrapped: Box::new(entity),
        };
    }
    Ok(BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope,
        name_discriminator,
        name,
        entity,
    }))
}

fn parse_exception_helper_prefix(value: &str) -> Option<StaticDataHelperFlavor> {
    let body = value.strip_prefix("_$")?.strip_suffix('$')?;
    let (tag, serial) = parse_exception_helper_body(body)?;
    Some(StaticDataHelperFlavor::Exception { tag, serial })
}

fn parse_raw_exception_helper(value: &str) -> Option<(ExceptionHelperTag, u32, &str)> {
    let body = value.strip_prefix("_$")?;
    let delimiter = body.find('$')?;
    let (prefix, identifier) = body.split_at(delimiter);
    let identifier = identifier.strip_prefix('$')?;
    if !is_identifier(identifier) {
        return None;
    }
    let (tag, serial) = parse_exception_helper_body(prefix)?;
    Some((tag, serial, identifier))
}

fn parse_exception_helper_body(body: &str) -> Option<(ExceptionHelperTag, u32)> {
    let (tag, digits) = [
        ("Catch", ExceptionHelperTag::Catch),
        ("ECT", ExceptionHelperTag::Ect),
        ("FL", ExceptionHelperTag::Fl),
        ("CH", ExceptionHelperTag::Ch),
        ("DC", ExceptionHelperTag::Dc),
        ("TL", ExceptionHelperTag::Tl),
    ]
    .into_iter()
    .find_map(|(prefix, tag)| body.strip_prefix(prefix).map(|digits| (tag, digits)))?;
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_uppercase())
        || (digits.len() > 1 && digits.ends_with('A'))
    {
        return None;
    }
    let mut serial = 0u32;
    let mut place = 1u32;
    let digit_count = digits.len();
    for (index, digit) in digits.bytes().enumerate() {
        serial = serial.checked_add(u32::from(digit - b'A').checked_mul(place)?)?;
        // `place` is needed only by a following least-significant-first digit.
        // In particular, every canonical seven-digit u32 value needs 26^6,
        // which fits, while the unused 26^7 does not.
        if index + 1 != digit_count {
            place = place.checked_mul(26)?;
        }
    }
    Some((tag, serial))
}

fn is_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|first| {
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn has_legacy_uppercase_grammar(input: &str) -> bool {
    input.as_bytes().windows(2).any(|pair| pair == b"$Q")
        && input[1..].bytes().all(|byte| !byte.is_ascii_lowercase())
}

fn parse_local_symbol(input: &str) -> Result<Option<BorlandSymbol>, ParseError> {
    let body = &input[1..];
    let Some((discriminator, after_discriminator)) = body.split_once('@') else {
        return Ok(None);
    };
    if !is_canonical_unsigned(discriminator) {
        return Ok(None);
    }
    let Some((function_scope, function_name, function_signature, class_name, final_component)) =
        parse_local_symbol_tail(after_discriminator)
    else {
        return Ok(None);
    };
    let delimiter = signature_delimiter(final_component);
    let (raw_name, encoded_signature) = delimiter.map_or((final_component, None), |index| {
        (
            &final_component[..index],
            Some(&final_component[index + 1..]),
        )
    });
    let scope = vec![ScopeComponent::LocalScope {
        discriminator: discriminator.to_owned(),
        function_scope,
        function_name,
        function_signature,
        class_name,
    }];
    let (name_discriminator, name) = parse_symbol_name(raw_name, &scope, 1)?;
    let entity = if let Some(signature) = encoded_signature {
        SymbolEntity::Function(parse_function_signature(signature, 1)?)
    } else {
        SymbolEntity::Data
    };
    Ok(Some(BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope,
        name_discriminator,
        name,
        entity,
    })))
}

fn parse_local_symbol_tail(
    tail: &str,
) -> Option<(
    Vec<ScopeComponent>,
    SymbolName,
    FunctionSignature,
    String,
    &str,
)> {
    for (boundary, _) in tail.match_indices('@') {
        let enclosing = &tail[..boundary];
        let remainder = &tail[boundary + 1..];
        let Some((class_name, final_component)) = remainder.split_once('@') else {
            continue;
        };
        if class_name.is_empty() || final_component.is_empty() {
            continue;
        }
        let Some((scope, name, signature)) = parse_enclosing_function(enclosing) else {
            continue;
        };
        return Some((
            scope,
            name,
            signature,
            class_name.to_owned(),
            final_component,
        ));
    }
    None
}

fn parse_enclosing_function(
    encoded: &str,
) -> Option<(Vec<ScopeComponent>, SymbolName, FunctionSignature)> {
    let candidate = format!("@{encoded}");
    let Ok(BorlandSymbol::Decorated(DecoratedSymbol {
        scope,
        name,
        entity: SymbolEntity::Function(signature),
        ..
    })) = parse(&candidate)
    else {
        return None;
    };
    Some((scope, name, signature))
}

fn parse_local_type_tail(
    tail: &str,
) -> Option<(Vec<ScopeComponent>, SymbolName, FunctionSignature, String)> {
    let tail = tail.strip_suffix('@').unwrap_or(tail);
    for (boundary, _) in tail.match_indices('@') {
        let enclosing = &tail[..boundary];
        let class_name = &tail[boundary + 1..];
        if class_name.is_empty() || class_name.contains('@') {
            continue;
        }
        let Some((scope, name, signature)) = parse_enclosing_function(enclosing) else {
            continue;
        };
        return Some((scope, name, signature, class_name.to_owned()));
    }
    None
}

fn input_offset(input: &str, part: &str) -> usize {
    part.as_ptr() as usize - input.as_ptr() as usize
}

fn signature_delimiter(body: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut template_depth = 0usize;
    for (index, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'%' => update_template_depth(bytes, index, &mut template_depth),
            b'$' if template_depth == 0 => {
                let suffix = &bytes[index + 1..];
                let starts_signature = suffix.starts_with(b"q")
                    || suffix.starts_with(b"xq")
                    || suffix.starts_with(b"wq")
                    || suffix.starts_with(b"xwq")
                    || suffix.starts_with(b"wxq")
                    || suffix.starts_with(b"vsn")
                    || suffix.starts_with(b"vsf");
                if !starts_signature {
                    continue;
                }
                let component_start = bytes[..index]
                    .iter()
                    .rposition(|byte| *byte == b'@')
                    .map_or(0, |separator| separator + 1);
                let starts_special_name =
                    bytes[component_start..index].iter().all(u8::is_ascii_digit)
                        && matches!(bytes.get(index + 1), Some(b'b' | b'o'));
                if !starts_special_name {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Proof: TDUMP `0x00416c60` treats `@` as `::` except inside `%...%`.
fn split_scopes(value: &str, base: usize) -> Result<Vec<&str>, ParseError> {
    let mut result = Vec::new();
    let mut start = 0;
    let mut template_depth = 0usize;
    let bytes = value.as_bytes();
    for (index, byte) in value.bytes().enumerate() {
        match byte {
            b'%' => update_template_depth(bytes, index, &mut template_depth),
            b'@' if template_depth == 0 => {
                result.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if template_depth != 0 {
        return Err(ParseError {
            offset: base + value.len(),
            kind: ParseErrorKind::UnexpectedEnd,
        });
    }
    result.push(&value[start..]);
    Ok(result)
}

fn update_template_depth(bytes: &[u8], index: usize, depth: &mut usize) {
    if *depth == 0 {
        *depth = 1;
        return;
    }
    // A nested template opener is followed by its identifier and `$` argument
    // list. This remains true when the identifier is reached recursively through
    // pointer, array, CV, function, or member-pointer type productions. Closing
    // percents are followed by `%`, `@`, or the end of the component.
    let mut cursor = index + 1;
    let valid_first = bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    if valid_first {
        cursor += 1;
        while bytes
            .get(cursor)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            cursor += 1;
        }
    }
    let mut digit_start = index;
    while digit_start > 0 && bytes[digit_start - 1].is_ascii_digit() {
        digit_start -= 1;
    }
    let follows_length = digit_start < index;
    let follows_scope_separator = bytes.get(index.wrapping_sub(1)) == Some(&b'@');
    if valid_first
        && bytes.get(cursor) == Some(&b'$')
        && (follows_length || follows_scope_separator)
    {
        *depth += 1;
    } else {
        *depth -= 1;
    }
}

fn parse_scope_component(
    value: &str,
    offset: usize,
    depth: usize,
) -> Result<ScopeComponent, ParseError> {
    if depth > MAX_RECURSIVE_DEPTH {
        return Err(ParseError {
            offset,
            kind: ParseErrorKind::NestingLimit,
        });
    }
    if value.is_empty() {
        Ok(ScopeComponent::GlobalNamespace)
    } else if value.starts_with('%') {
        if !value.ends_with('%') {
            return Err(ParseError {
                offset: offset + value.len(),
                kind: ParseErrorKind::UnexpectedEnd,
            });
        }
        let inner = &value[1..value.len() - 1];
        let split = inner.find('$').unwrap_or(inner.len());
        let name = inner[..split].to_owned();
        let mut parser = Parser::new(&inner[split..], offset + 1 + split);
        let mut arguments = Vec::new();
        while parser.peek() == Some(b'$') {
            parser.expect(b'$')?;
            if matches!(parser.peek(), None | Some(b'$' | b'%')) {
                arguments.push(TemplateArgument::UnsupportedCompilerValue {
                    compiler_kind: None,
                    identity: crate::UnsupportedCompilerValueIdentity::UnknownFromMangledBytes,
                });
                continue;
            }
            let tag = parser.next()?;
            match tag {
                b't' => arguments.push(TemplateArgument::Type {
                    ty: parser.parse_type(depth + 1, &[])?,
                }),
                b'i' | b'j' | b'g' => {
                    let ty = parser.parse_type(depth + 1, &[])?;
                    parser.expect(b'$')?;
                    let value = parser.take_identifier_until(b"$%")?;
                    if tag == b'i' && !is_canonical_signed(&value) {
                        return Err(ParseError {
                            offset: parser.absolute_offset().saturating_sub(value.len()),
                            kind: ParseErrorKind::InvalidNumber,
                        });
                    }
                    if tag == b'j' && !is_canonical_wide(&value) {
                        return Err(ParseError {
                            offset: parser.absolute_offset().saturating_sub(value.len()),
                            kind: ParseErrorKind::InvalidNumber,
                        });
                    }
                    arguments.push(match tag {
                        b'i' => TemplateArgument::Integral { ty, value },
                        b'j' => TemplateArgument::WideIntegral {
                            ty,
                            value: parsed_wide_integral_value(value),
                        },
                        b'g' => TemplateArgument::GlobalAddress {
                            ty,
                            name: Box::new(parse_address_identifier(&value, offset, depth + 1)?),
                            identity: crate::GlobalAddressIdentity::UnknownFromMangledBytes,
                        },
                        _ => unreachable!(),
                    });
                }
                b'm' => {
                    let ty = parser.parse_type(depth + 1, &[])?;
                    parser.expect(b'$')?;
                    let owner_text = parser.take_identifier_until(b"$")?;
                    parser.expect(b'$')?;
                    let member = parser.take_identifier_until(b"$%")?;
                    let owner = Box::new(parse_address_identifier(&owner_text, offset, depth + 1)?);
                    let member = Box::new(parse_address_identifier(&member, offset, depth + 1)?);
                    arguments.push(TemplateArgument::MemberAddress {
                        ty,
                        owner,
                        member,
                        identity: crate::MemberAddressIdentity::UnknownFromMangledBytes,
                    });
                }
                _ => {
                    return Err(ParseError {
                        offset: parser.absolute_offset().saturating_sub(1),
                        kind: ParseErrorKind::InvalidTemplateArgument { tag },
                    });
                }
            }
        }
        Ok(ScopeComponent::Template { name, arguments })
    } else if value.contains('$') {
        Ok(ScopeComponent::CompilerGeneratedIdentifier {
            name: value.to_owned(),
        })
    } else {
        Ok(ScopeComponent::Identifier {
            name: value.to_owned(),
        })
    }
}

fn parse_address_identifier(
    value: &str,
    offset: usize,
    depth: usize,
) -> Result<ScopeComponent, ParseError> {
    if value.is_empty() {
        Ok(ScopeComponent::EmptyIdentifier)
    } else {
        parse_scope_component(value, offset, depth)
    }
}

fn parse_symbol_name(
    value: &str,
    _scope: &[ScopeComponent],
    offset: usize,
) -> Result<(Option<String>, SymbolName), ParseError> {
    // TDUMP 0x00417d04 advances past decimal discriminator bytes immediately
    // after the final scope separator before classifying the base name.
    let discriminator_len = value.bytes().take_while(u8::is_ascii_digit).count();
    let discriminator = &value[..discriminator_len];
    let value = &value[discriminator_len..];
    if !discriminator.is_empty() && !is_canonical_unsigned(discriminator) {
        return Err(ParseError {
            offset,
            kind: ParseErrorKind::InvalidNumber,
        });
    }
    if let Some(token) = value.strip_prefix("$b") {
        let name = match token {
            "ctr" => Ok(SymbolName::Constructor),
            "dtr" => Ok(SymbolName::Destructor),
            _ => operator(token)
                .map(|operator| SymbolName::Operator { operator })
                .ok_or_else(|| ParseError {
                    offset: offset + 2,
                    kind: ParseErrorKind::InvalidOperator {
                        token: token.to_owned(),
                    },
                }),
        }?;
        return Ok((
            (!discriminator.is_empty()).then(|| discriminator.to_owned()),
            name,
        ));
    }
    if let Some(encoded_type) = value.strip_prefix("$o") {
        let mut parser = Parser::new(encoded_type, offset + 2);
        let target = parser.parse_type(0, &[])?;
        parser.finish()?;
        return Ok((
            (!discriminator.is_empty()).then(|| discriminator.to_owned()),
            SymbolName::Conversion { target },
        ));
    }
    if value.is_empty() && discriminator_len != 0 {
        let index = discriminator.parse().map_err(|_| ParseError {
            offset,
            kind: ParseErrorKind::InvalidNumber,
        })?;
        return Ok((
            None,
            SymbolName::AnonymousCompilerSlot {
                index: Some(index),
                provenance: crate::CompilerSlotProvenance::NumericOrCompilerGenerated,
            },
        ));
    }
    if value.is_empty() {
        return Ok((
            None,
            SymbolName::AnonymousCompilerSlot {
                index: None,
                provenance: crate::CompilerSlotProvenance::CompilerGenerated,
            },
        ));
    }
    let name = if value.starts_with('%') && value.ends_with('%') {
        match parse_scope_component(value, offset + discriminator_len, 0)? {
            ScopeComponent::Template { name, arguments } => {
                SymbolName::Template { name, arguments }
            }
            _ => unreachable!("percent-delimited component must parse as a template"),
        }
    } else if value.contains('$') {
        SymbolName::CompilerGeneratedIdentifier {
            name: value.to_owned(),
        }
    } else {
        SymbolName::Identifier {
            name: value.to_owned(),
        }
    };
    Ok((
        (!discriminator.is_empty()).then(|| discriminator.to_owned()),
        name,
    ))
}

fn parse_function_signature(encoded: &str, offset: usize) -> Result<FunctionSignature, ParseError> {
    let mut parser = Parser::new(encoded, offset);
    let qualifiers = parser.parse_cv()?;
    parser.expect(b'q')?;
    let (calling_convention, save_registers) = parser.parse_calling_convention()?;
    // BCC32 0x00471ce0 + 0x00471784 emit only parameters here. Return types
    // occur after `$` exclusively inside recursive function type kind 0x16.
    let (parameters, variadic) = parser.parse_argument_list(0, None)?;
    parser.finish()?;
    Ok(FunctionSignature {
        parameters,
        variadic,
        calling_convention,
        qualifiers,
        save_registers,
    })
}

struct Parser<'a> {
    input: &'a [u8],
    position: usize,
    base: usize,
    allow_direct_local_type: bool,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str, base: usize) -> Self {
        Self {
            input: input.as_bytes(),
            position: 0,
            base,
            allow_direct_local_type: false,
        }
    }

    fn absolute_offset(&self) -> usize {
        self.base + self.position
    }

    fn is_empty(&self) -> bool {
        self.position == self.input.len()
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn next(&mut self) -> Result<u8, ParseError> {
        let byte = self.peek().ok_or(ParseError {
            offset: self.absolute_offset(),
            kind: ParseErrorKind::UnexpectedEnd,
        })?;
        self.position += 1;
        Ok(byte)
    }

    fn expect(&mut self, expected: u8) -> Result<(), ParseError> {
        let offset = self.absolute_offset();
        let actual = self.next()?;
        if actual == expected {
            Ok(())
        } else {
            Err(ParseError {
                offset,
                kind: ParseErrorKind::UnexpectedByte { byte: actual },
            })
        }
    }

    fn finish(&self) -> Result<(), ParseError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::TrailingInput,
            })
        }
    }

    fn take_until_any(&mut self, delimiters: &[u8]) -> String {
        let start = self.position;
        while self.peek().is_some_and(|byte| !delimiters.contains(&byte)) {
            self.position += 1;
        }
        String::from_utf8_lossy(&self.input[start..self.position]).into_owned()
    }

    fn take_identifier_until(&mut self, delimiters: &[u8]) -> Result<String, ParseError> {
        if self.peek() != Some(b'%') {
            return Ok(self.take_until_any(delimiters));
        }
        let start = self.position;
        let mut template_depth = 0usize;
        while let Some(byte) = self.peek() {
            if byte == b'%' {
                update_template_depth(self.input, self.position, &mut template_depth);
            }
            self.position += 1;
            if template_depth == 0 {
                return Ok(String::from_utf8_lossy(&self.input[start..self.position]).into_owned());
            }
        }
        Err(ParseError {
            offset: self.absolute_offset(),
            kind: ParseErrorKind::UnexpectedEnd,
        })
    }

    fn parse_cv(&mut self) -> Result<CvQualifiers, ParseError> {
        let mut qualifiers = CvQualifiers::default();
        if self.peek() == Some(b'x') {
            qualifiers.is_const = true;
            self.position += 1;
        }
        if self.peek() == Some(b'w') {
            qualifiers.is_volatile = true;
            self.position += 1;
        }
        if matches!(self.peek(), Some(b'x' | b'w')) {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::UnexpectedByte {
                    byte: self.peek().expect("matched"),
                },
            });
        }
        Ok(qualifiers)
    }

    /// Proof: calling-convention switches in TDUMP `0x004170cc` and `0x00417d04`.
    fn parse_calling_convention(&mut self) -> Result<(CallingConvention, bool), ParseError> {
        let mut convention = CallingConvention::Cdecl;
        let mut save_registers = false;
        if self.peek() == Some(b'q') && self.position + 1 < self.input.len() {
            let code = self.input[self.position + 1];
            let recognized = match code {
                b'c' => Some(CallingConvention::Cdecl),
                b'p' => Some(CallingConvention::Pascal),
                b'r' => Some(CallingConvention::Fastcall),
                b'f' => Some(CallingConvention::Fortran),
                b's' => Some(CallingConvention::Stdcall),
                b'y' => Some(CallingConvention::Syscall),
                b'i' => Some(CallingConvention::Interrupt),
                b'g' => {
                    save_registers = true;
                    Some(convention)
                }
                _ => None,
            };
            if let Some(value) = recognized {
                convention = value;
                self.position += 2;
                if self.peek() == Some(b'q')
                    && self
                        .input
                        .get(self.position + 1)
                        .is_some_and(|next| b"cprfsyig".contains(next))
                {
                    return Err(ParseError {
                        offset: self.absolute_offset(),
                        kind: ParseErrorKind::UnexpectedByte { byte: b'q' },
                    });
                }
            }
        }
        Ok((convention, save_registers))
    }

    /// Proof: TDUMP argument parser `0x00417a78` including `t` back-references.
    #[allow(clippy::too_many_lines)] // One loop mirroring the proof function.
    fn parse_argument_list(
        &mut self,
        depth: usize,
        terminator: Option<u8>,
    ) -> Result<(Vec<Type>, bool), ParseError> {
        let mut parameters = Vec::new();
        let mut backrefs = Vec::new();
        let mut variadic = false;
        if self.peek() == Some(b'v') {
            self.position += 1;
            if self.peek() == Some(b'e') {
                self.position += 1;
                return Ok((parameters, true));
            }
            return Ok((parameters, false));
        }
        if self.peek().is_none() || self.peek() == terminator || self.peek() == Some(b'e') {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::UnexpectedEnd,
            });
        }
        while let Some(byte) = self.peek() {
            if Some(byte) == terminator {
                break;
            }
            if byte == b'e' {
                self.position += 1;
                variadic = true;
                break;
            }
            let parameter_qualifiers = self.parse_cv()?;
            let byte = self.peek().ok_or(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::UnexpectedEnd,
            })?;
            let raw_type_offset = self.absolute_offset();
            let (raw_type, back_reference) = if byte == b't' {
                let reference_offset = self.absolute_offset();
                self.position += 1;
                let code = self.next()?;
                let index = if code.is_ascii_digit() {
                    usize::from(code - b'0')
                } else if code.is_ascii_lowercase() {
                    usize::from(code - b'a' + 10)
                } else {
                    return Err(ParseError {
                        offset: reference_offset + 1,
                        kind: ParseErrorKind::UnexpectedByte { byte: code },
                    });
                };
                let raw_type = index
                    .checked_sub(1)
                    .and_then(|zero_based| backrefs.get(zero_based))
                    .cloned()
                    .ok_or(ParseError {
                        offset: reference_offset,
                        kind: ParseErrorKind::InvalidBackReference { index },
                    })?;
                (raw_type, Some(index))
            } else {
                (self.parse_type(depth + 1, &backrefs)?, None)
            };
            if let Some(index) =
                mandatory_backref_index(back_reference, parameter_qualifiers, &raw_type, &backrefs)
                    .filter(|_| !ilink_map_quirk())
            {
                return Err(ParseError {
                    offset: raw_type_offset,
                    kind: ParseErrorKind::InvalidBackReference { index: index + 1 },
                });
            }
            let explicit_repeat = back_reference.is_none()
                && (parameter_qualifiers != CvQualifiers::default()
                    || parser_backref_eligible(&raw_type))
                && backrefs
                    .iter()
                    .any(|candidate| parser_types_equivalent(candidate, &raw_type));
            // ilink32's repeat table keeps a parameter's cv flags with its type.
            backrefs.push(
                if ilink_map_quirk() && parameter_qualifiers != CvQualifiers::default() {
                    Type::Qualified {
                        qualifiers: parameter_qualifiers,
                        ty: Box::new(raw_type.clone()),
                    }
                } else {
                    raw_type.clone()
                },
            );
            parameters.push(if let Some(index) = back_reference {
                Type::ParameterBackReference {
                    qualifiers: parameter_qualifiers,
                    index: u8::try_from(index).map_err(|_| ParseError {
                        offset: self.absolute_offset(),
                        kind: ParseErrorKind::InvalidBackReference { index },
                    })?,
                    ty: Box::new(raw_type),
                }
            } else if explicit_repeat {
                Type::ExplicitParameter {
                    qualifiers: parameter_qualifiers,
                    ty: Box::new(raw_type),
                }
            } else if parameter_qualifiers == CvQualifiers::default() {
                raw_type
            } else {
                Type::ParameterQualified {
                    qualifiers: parameter_qualifiers,
                    ty: Box::new(raw_type),
                }
            });
        }
        Ok((parameters, variadic))
    }

    /// Proof: TDUMP recursive type decoder `0x004170cc`.
    #[allow(clippy::too_many_lines)] // Kept as one dispatch to mirror the proof function's switch.
    fn parse_type(&mut self, depth: usize, backrefs: &[Type]) -> Result<Type, ParseError> {
        if depth > MAX_RECURSIVE_DEPTH {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::NestingLimit,
            });
        }
        let allow_direct_local_type = std::mem::take(&mut self.allow_direct_local_type);
        let qualifiers = self.parse_cv()?;
        // Cleaned BCC32 `mangleEmitType` 0x00471580 emits primitive-table kind
        // 0x12 as terminal `ur`. Descriptor/template/function-type producers
        // may emit their independent CV bytes before that terminal, so
        // recognize it only after consuming canonical `x`/`w` qualifiers.
        if self.input[self.position..].starts_with(b"ur") {
            self.position += 2;
            let mut ty = primitive(PrimitiveType::InternalUr);
            if qualifiers != CvQualifiers::default() {
                ty = Type::Qualified {
                    qualifiers,
                    ty: Box::new(ty),
                };
            }
            return Ok(ty);
        }
        // Pointer/reference chains are common and BCC32 permits them up to the
        // emitted-name byte bound. Peel simple nodes iteratively so a valid
        // 239-level source name cannot exhaust Rust's call stack.
        let mut simple_indirections = Vec::new();
        loop {
            let token = match (self.peek(), self.input.get(self.position + 1).copied()) {
                (Some(b'u'), Some(b'p')) => Some((2, IndirectionFamily::Kind14, false)),
                (Some(b'u'), Some(b'm')) => Some((2, IndirectionFamily::Kind14, true)),
                (Some(b'p'), _) => Some((1, IndirectionFamily::Kind11, false)),
                (Some(b'r'), _) => Some((1, IndirectionFamily::Kind11, true)),
                (Some(b'n'), _) => Some((1, IndirectionFamily::Kind13, false)),
                (Some(b'm'), _) => Some((1, IndirectionFamily::Kind13, true)),
                _ => None,
            };
            let Some((width, family, is_reference)) = token else {
                break;
            };
            let after = self.input.get(self.position + width).copied();
            if matches!(after, Some(b'x' | b'w' | b'q')) {
                break;
            }
            self.position += width;
            simple_indirections.push((family, is_reference));
        }
        if !simple_indirections.is_empty() {
            let nested_depth = depth + simple_indirections.len();
            if nested_depth > MAX_INDIRECTION_DEPTH {
                return Err(ParseError {
                    offset: self.absolute_offset(),
                    kind: ParseErrorKind::NestingLimit,
                });
            }
            let mut ty = self.parse_type(depth, backrefs)?;
            for (indirection_family, is_reference) in simple_indirections.into_iter().rev() {
                ty = if is_reference {
                    Type::Reference {
                        ty: Box::new(ty),
                        indirection_family,
                        equality_identity:
                            crate::PointerTypeEqualityIdentity::UnknownFromMangledBytes,
                    }
                } else {
                    Type::Pointer {
                        ty: Box::new(ty),
                        indirection_family,
                        equality_identity:
                            crate::PointerTypeEqualityIdentity::UnknownFromMangledBytes,
                    }
                };
            }
            if qualifiers != CvQualifiers::default() {
                ty = Type::Qualified {
                    qualifiers,
                    ty: Box::new(ty),
                };
            }
            return Ok(ty);
        }
        let mut signedness = None;
        let kind14_indirection = matches!(
            (self.peek(), self.input.get(self.position + 1).copied()),
            (Some(b'u'), Some(b'p' | b'm'))
        );
        if kind14_indirection {
            self.position += 1;
        } else {
            match self.peek() {
                Some(b'u') => {
                    signedness = Some(Signedness::Unsigned);
                    self.position += 1;
                }
                Some(b'z') => {
                    signedness = Some(Signedness::Signed);
                    self.position += 1;
                }
                _ => {}
            }
        }
        if matches!(self.peek(), Some(b'u' | b'z' | b'x' | b'w')) {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::UnexpectedByte {
                    byte: self.peek().expect("matched"),
                },
            });
        }
        let start = self.absolute_offset();
        let code = self.next()?;
        let mut ty = match code {
            b'?' => Type::Unknown,
            b'b' => primitive(PrimitiveType::Wchar),
            b'c' => primitive(PrimitiveType::Char),
            b'd' => primitive(PrimitiveType::Double),
            b'f' => primitive(PrimitiveType::Float),
            b'g' => primitive(PrimitiveType::LongDouble),
            b'i' => primitive(PrimitiveType::Int),
            b'j' => primitive(PrimitiveType::Int64),
            b'l' => primitive(PrimitiveType::Long),
            b's' => primitive(PrimitiveType::Short),
            b'v' => primitive(PrimitiveType::Void),
            b'p' | b'r' | b'm' | b'n' => {
                let (indirection_family, is_reference) = if kind14_indirection {
                    match code {
                        b'p' => (IndirectionFamily::Kind14, false),
                        b'm' => (IndirectionFamily::Kind14, true),
                        _ => unreachable!("kind-0x14 prefix admitted only before p/m"),
                    }
                } else {
                    match code {
                        b'p' => (IndirectionFamily::Kind11, false),
                        b'r' => (IndirectionFamily::Kind11, true),
                        b'n' => (IndirectionFamily::Kind13, false),
                        b'm' => (IndirectionFamily::Kind13, true),
                        _ => unreachable!(),
                    }
                };
                if indirection_family == IndirectionFamily::Kind14
                    && matches!(self.peek(), Some(b'x' | b'w'))
                {
                    return Err(ParseError {
                        offset: self.absolute_offset(),
                        kind: ParseErrorKind::UnexpectedByte {
                            byte: self.peek().expect("matched"),
                        },
                    });
                }
                let pointer_cv = self.parse_cv()?;
                let is_function = self.peek() == Some(b'q');
                let (calling_convention, save_registers) = if is_function {
                    self.position += 1;
                    self.parse_calling_convention()?
                } else {
                    (CallingConvention::Cdecl, false)
                };
                let mut inner = if is_function {
                    let (parameters, variadic) = self.parse_argument_list(depth + 1, Some(b'$'))?;
                    self.expect(b'$')?;
                    let return_type = Box::new(self.parse_type(depth + 1, backrefs)?);
                    Type::Function {
                        return_type,
                        parameters,
                        variadic,
                        calling_convention,
                        save_registers,
                        equality_identity:
                            crate::FunctionTypeEqualityIdentity::UnknownFromMangledBytes,
                    }
                } else {
                    self.parse_type(depth + 1, backrefs)?
                };
                if pointer_cv != CvQualifiers::default() {
                    inner = Type::Qualified {
                        qualifiers: pointer_cv,
                        ty: Box::new(inner),
                    };
                }
                if is_reference {
                    Type::Reference {
                        ty: Box::new(inner),
                        indirection_family,
                        equality_identity:
                            crate::PointerTypeEqualityIdentity::UnknownFromMangledBytes,
                    }
                } else {
                    Type::Pointer {
                        ty: Box::new(inner),
                        indirection_family,
                        equality_identity:
                            crate::PointerTypeEqualityIdentity::UnknownFromMangledBytes,
                    }
                }
            }
            b'q' => {
                let (calling_convention, save_registers) = self.parse_calling_convention()?;
                let (parameters, variadic) = self.parse_argument_list(depth + 1, Some(b'$'))?;
                self.expect(b'$')?;
                let return_type = Box::new(self.parse_type(depth + 1, backrefs)?);
                Type::Function {
                    return_type,
                    parameters,
                    variadic,
                    calling_convention,
                    save_registers,
                    equality_identity: crate::FunctionTypeEqualityIdentity::UnknownFromMangledBytes,
                }
            }
            b'a' => {
                let mut dimensions = Vec::new();
                loop {
                    let dimension = if self.peek() == Some(b'0') {
                        self.position += 1;
                        if self.peek() != Some(b'$') {
                            return Err(ParseError {
                                offset: self.absolute_offset().saturating_sub(1),
                                kind: ParseErrorKind::InvalidNumber,
                            });
                        }
                        None
                    } else {
                        let dimension = self.take_until_any(b"$");
                        let Some(raw_dimension) = parse_bcc32_decimal_u32(&dimension) else {
                            return Err(ParseError {
                                offset: start,
                                kind: ParseErrorKind::InvalidNumber,
                            });
                        };
                        if raw_dimension == 0 {
                            return Err(ParseError {
                                offset: start,
                                kind: ParseErrorKind::InvalidNumber,
                            });
                        }
                        Some(u64::from(raw_dimension))
                    };
                    self.expect(b'$')?;
                    dimensions.push(dimension);
                    if self.peek() != Some(b'a') {
                        break;
                    }
                    self.position += 1;
                }
                Type::Array {
                    dimensions,
                    ty: Box::new(self.parse_type(depth + 1, backrefs)?),
                }
            }
            b'M' => {
                let class = self.parse_length_name(depth + 1)?;
                Type::MemberPointer {
                    class,
                    ty: Box::new(self.parse_type(depth + 1, backrefs)?),
                    identity: crate::MemberPointerIdentity::UnknownFromMangledBytes,
                }
            }
            b'y' => {
                let flavor_offset = self.absolute_offset();
                let flavor = match self.next()? {
                    b'n' => ClosureFlavor::Near,
                    b'f' => ClosureFlavor::Far,
                    byte => {
                        return Err(ParseError {
                            offset: flavor_offset,
                            kind: ParseErrorKind::UnexpectedByte { byte },
                        });
                    }
                };
                Type::Closure {
                    flavor,
                    ty: Box::new(self.parse_type(depth + 1, backrefs)?),
                    identity: crate::ClosureIdentity::UnknownFromMangledBytes,
                }
            }
            b't' => {
                let code = self.next()?;
                let index = if code.is_ascii_digit() {
                    usize::from(code - b'0')
                } else if code.is_ascii_lowercase() {
                    usize::from(code - b'a' + 10)
                } else {
                    return Err(ParseError {
                        offset: start + 1,
                        kind: ParseErrorKind::UnexpectedByte { byte: code },
                    });
                };
                index
                    .checked_sub(1)
                    .and_then(|zero_based| backrefs.get(zero_based))
                    .cloned()
                    .ok_or(ParseError {
                        offset: start,
                        kind: ParseErrorKind::InvalidBackReference { index },
                    })?
            }
            byte if allow_direct_local_type
                && byte.is_ascii_digit()
                && self.input[self.position..]
                    .iter()
                    .copied()
                    .find(|next| !next.is_ascii_digit())
                    == Some(b'@') =>
            {
                self.position -= 1;
                let text = std::str::from_utf8(&self.input[self.position..]).expect("ASCII input");
                let Some((discriminator, after_discriminator)) = text.split_once('@') else {
                    return Err(ParseError {
                        offset: start,
                        kind: ParseErrorKind::UnexpectedEnd,
                    });
                };
                if !is_canonical_unsigned(discriminator) {
                    return Err(ParseError {
                        offset: start,
                        kind: ParseErrorKind::InvalidNumber,
                    });
                }
                let Some((function_scope, function_name, function_signature, class_name)) =
                    parse_local_type_tail(after_discriminator)
                else {
                    return Err(ParseError {
                        offset: start,
                        kind: ParseErrorKind::UnexpectedEnd,
                    });
                };
                self.position = self.input.len();
                Type::Named {
                    name: vec![ScopeComponent::LocalScope {
                        discriminator: discriminator.to_owned(),
                        function_scope,
                        function_name,
                        function_signature,
                        class_name,
                    }],
                    provenance: crate::NamedTypeProvenance::Ordinary,
                    identity: crate::NamedTypeIdentity::UnknownFromMangledBytes,
                }
            }
            byte if byte.is_ascii_digit() => {
                if byte == b'0' {
                    Type::AnonymousOrEmpty
                } else {
                    self.position -= 1;
                    let name_start = self.position;
                    let name = self.parse_length_name(depth + 1)?;
                    if self.input[name_start..self.position].contains(&b'@') && ilink_map_quirk() {
                        self.position = (self.position + 1).min(self.input.len());
                    }
                    if matches!(name.as_slice(), [ScopeComponent::Identifier { name }] if name == "bool")
                    {
                        primitive(PrimitiveType::Bool)
                    } else if let [ScopeComponent::Identifier { name }] = name.as_slice()
                        && let Some((
                            discriminator,
                            function_scope,
                            function_name,
                            function_signature,
                        )) = self.parse_local_type_postfix()
                    {
                        Type::LocalNamed {
                            name: name.clone(),
                            discriminator,
                            function_scope,
                            function_name: Box::new(function_name),
                            function_signature,
                        }
                    } else {
                        let provenance =
                            if matches!(name.as_slice(), [ScopeComponent::Identifier { .. }]) {
                                crate::NamedTypeProvenance::OrdinaryOrUndiscriminatedLocal
                            } else {
                                crate::NamedTypeProvenance::Ordinary
                            };
                        Type::Named {
                            name,
                            provenance,
                            identity: crate::NamedTypeIdentity::UnknownFromMangledBytes,
                        }
                    }
                }
            }
            byte => {
                return Err(ParseError {
                    offset: start,
                    kind: ParseErrorKind::UnexpectedByte { byte },
                });
            }
        };
        if signedness == Some(Signedness::Signed)
            && !matches!(
                ty,
                Type::Primitive {
                    primitive: PrimitiveType::Char
                }
            )
        {
            return Err(ParseError {
                offset: start.saturating_sub(1),
                kind: ParseErrorKind::UnexpectedByte { byte: b'z' },
            });
        }
        if signedness == Some(Signedness::Unsigned)
            && !matches!(
                ty,
                Type::Primitive {
                    primitive: PrimitiveType::Char
                        | PrimitiveType::Short
                        | PrimitiveType::Int
                        | PrimitiveType::Long
                        | PrimitiveType::Int64
                }
            )
        {
            return Err(ParseError {
                offset: start.saturating_sub(1),
                kind: ParseErrorKind::UnexpectedByte { byte: b'u' },
            });
        }
        if let Some(value) = signedness {
            ty = Type::Signedness {
                signedness: value,
                ty: Box::new(ty),
            };
        }
        if qualifiers != CvQualifiers::default() {
            ty = Type::Qualified {
                qualifiers,
                ty: Box::new(ty),
            };
        }
        Ok(ty)
    }

    fn parse_length_name(&mut self, depth: usize) -> Result<Vec<ScopeComponent>, ParseError> {
        if depth > MAX_RECURSIVE_DEPTH {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::NestingLimit,
            });
        }
        let number_offset = self.absolute_offset();
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        if start == self.position {
            return Err(ParseError {
                offset: number_offset,
                kind: ParseErrorKind::InvalidNumber,
            });
        }
        let encoded_length =
            std::str::from_utf8(&self.input[start..self.position]).expect("ASCII digits");
        let length: usize = encoded_length.parse().map_err(|_| ParseError {
            offset: number_offset,
            kind: ParseErrorKind::InvalidNumber,
        })?;
        if length.to_string() != encoded_length {
            return Err(ParseError {
                offset: number_offset,
                kind: ParseErrorKind::InvalidNumber,
            });
        }
        let end = self.position.checked_add(length).ok_or(ParseError {
            offset: number_offset,
            kind: ParseErrorKind::InvalidNumber,
        })?;
        if end > self.input.len() {
            return Err(ParseError {
                offset: self.absolute_offset(),
                kind: ParseErrorKind::UnexpectedEnd,
            });
        }
        let text = std::str::from_utf8(&self.input[self.position..end]).expect("ASCII input");
        self.position = end;
        split_scopes(text, self.base + start)?
            .into_iter()
            .map(|part| parse_scope_component(part, self.base + start, depth + 1))
            .collect()
    }

    fn parse_local_type_postfix(
        &mut self,
    ) -> Option<(String, Vec<ScopeComponent>, SymbolName, FunctionSignature)> {
        let start = self.position;
        let remaining = std::str::from_utf8(&self.input[start..]).ok()?;
        let (discriminator, after_discriminator) = remaining.split_once('@')?;
        if !is_canonical_unsigned(discriminator) {
            return None;
        }
        let prefix_len = discriminator.len() + 1;
        for (relative_end, _) in after_discriminator.match_indices('@') {
            let enclosing = &after_discriminator[..relative_end];
            let Some((function_scope, function_name, function_signature)) =
                parse_enclosing_function(enclosing)
            else {
                continue;
            };
            self.position = start + prefix_len + relative_end + 1;
            return Some((
                discriminator.to_owned(),
                function_scope,
                function_name,
                function_signature,
            ));
        }
        None
    }
}

fn parser_backref_eligible(ty: &Type) -> bool {
    match ty {
        Type::Primitive {
            primitive: PrimitiveType::Bool | PrimitiveType::InternalUr,
        }
        | Type::Named { .. }
        | Type::LocalNamed { .. }
        | Type::Pointer { .. }
        | Type::Reference { .. }
        | Type::Array { .. }
        | Type::Function { .. }
        | Type::MemberPointer { .. }
        | Type::Closure { .. }
        | Type::KnownAnonymousOrEmpty { .. } => true,
        Type::Signedness { ty, .. } | Type::Qualified { ty, .. } => parser_backref_eligible(ty),
        Type::Unknown
        | Type::AnonymousOrEmpty
        | Type::Primitive { .. }
        | Type::InternalIdentityValue { .. }
        | Type::ParameterQualified { .. }
        | Type::ExplicitParameter { .. }
        | Type::ParameterBackReference { .. } => false,
    }
}

fn mandatory_backref_index(
    existing_reference: Option<usize>,
    qualifiers: CvQualifiers,
    raw_type: &Type,
    prior: &[Type],
) -> Option<usize> {
    (existing_reference.is_none()
        && (qualifiers != CvQualifiers::default() || parser_backref_eligible(raw_type)))
    .then(|| {
        prior
            .iter()
            .position(|candidate| crate::encode::compiler_equivalence_forced(candidate, raw_type))
    })
    .flatten()
}

fn parser_types_equivalent(lhs: &Type, rhs: &Type) -> bool {
    // Structural equality is sufficient only to classify an explicitly
    // repeated full spelling. `ExplicitParameter` forces those bytes back out;
    // it never authorizes an inferred `tN`. Hidden parsed identities therefore
    // remain unknown to the semantic encoder.
    lhs == rhs || crate::encode::canonical_backref_equivalent(lhs, rhs)
}

fn is_canonical_unsigned(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u64>()
            .is_ok_and(|parsed| parsed.to_string() == value)
}

fn parse_bcc32_decimal_u32(value: &str) -> Option<u32> {
    value
        .parse::<i32>()
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .map(|parsed| u32::from_ne_bytes(parsed.to_ne_bytes()))
}

fn is_canonical_signed(value: &str) -> bool {
    value
        .parse::<i32>()
        .is_ok_and(|parsed| parsed.to_string() == value)
}

fn is_canonical_wide(value: &str) -> bool {
    value.is_empty()
        || value
            .parse::<u64>()
            .is_ok_and(|parsed| parsed != 0 && parsed.to_string() == value && !value.ends_with('0'))
}

fn parsed_wide_integral_value(value: String) -> crate::WideIntegralValue {
    // `0x004711d8` enters its digit loop iff raw is nonzero. Trailing-zero
    // loss makes nonempty spellings ambiguous, but empty uniquely proves zero.
    if value.is_empty() {
        crate::WideIntegralValue::ProducerKnownRaw { raw_value: 0 }
    } else {
        crate::WideIntegralValue::EmittedUnknownRaw { digits: value }
    }
}

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

/// Proof: the table at `0x004342ac`, consumed by TDUMP `0x00416c0c`.
fn operator(token: &str) -> Option<Operator> {
    Some(match token {
        "add" => Operator::Add,
        "adr" => Operator::AddressOf,
        "and" => Operator::BitAnd,
        "asg" => Operator::Assign,
        "land" => Operator::LogicalAnd,
        "lor" => Operator::LogicalOr,
        "call" => Operator::Call,
        "fnc" => Operator::FunctionCall,
        "coma" => Operator::Comma,
        "cmp" => Operator::Complement,
        "dec" => Operator::Decrement,
        "dele" => Operator::Delete,
        "div" => Operator::Divide,
        "eql" => Operator::Equal,
        "geq" => Operator::GreaterEqual,
        "gtr" => Operator::Greater,
        "inc" => Operator::Increment,
        "ind" => Operator::Dereference,
        "leq" => Operator::LessEqual,
        "lsh" => Operator::ShiftLeft,
        "lss" => Operator::Less,
        "mod" => Operator::Modulo,
        "mul" => Operator::Multiply,
        "neq" => Operator::NotEqual,
        "new" => Operator::New,
        "not" => Operator::LogicalNot,
        "or" => Operator::BitOr,
        "rand" => Operator::AndAssign,
        "rdiv" => Operator::DivideAssign,
        "rlsh" => Operator::ShiftLeftAssign,
        "rmin" => Operator::SubtractAssign,
        "rmod" => Operator::ModuloAssign,
        "rmul" => Operator::MultiplyAssign,
        "ror" => Operator::OrAssign,
        "rplu" => Operator::AddAssign,
        "rrsh" => Operator::ShiftRightAssign,
        "rsh" => Operator::ShiftRight,
        "rxor" => Operator::XorAssign,
        "sub" => Operator::Subtract,
        "subs" => Operator::Subscript,
        "xor" => Operator::BitXor,
        "arow" => Operator::Arrow,
        "arwm" => Operator::ArrowMember,
        "nwa" => Operator::NewArray,
        "dla" => Operator::DeleteArray,
        _ => return None,
    })
}
