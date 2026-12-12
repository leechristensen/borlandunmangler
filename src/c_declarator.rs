//! The name-aware C declarator: flattened identifier, parameter list, lowerings.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::c::CDeclarator;
use crate::{
    BorlandSymbol, CallingConvention, CvQualifiers, FunctionSignature, IndirectionFamily,
    PrimitiveType, ScopeComponent, Signedness, SymbolEntity, Type, encode, render,
};

pub(crate) fn c_declarator(symbol: &BorlandSymbol) -> Option<CDeclarator> {
    let BorlandSymbol::Decorated(decorated) = symbol else {
        return None;
    };
    let signature = match &decorated.entity {
        SymbolEntity::Function(signature) => signature,
        SymbolEntity::EmptyPrefixWrapper { wrapped }
        | SymbolEntity::TemplateStaticDataHelper { wrapped, .. } => match wrapped.as_ref() {
            SymbolEntity::Function(signature) => signature,
            _ => return None,
        },
        _ => return None,
    };
    let (_, qualified_name, _) = crate::render::render_function_identity(decorated);
    let identifier = collision_resistant_identifier(&qualified_name, symbol);
    let mut lowerings = Vec::new();
    let parameters = render_parameters(signature, &mut lowerings);
    if signature.calling_convention != CallingConvention::Cdecl {
        lowerings.push(format!(
            "Borland {:?} calling convention omitted from portable C declarator",
            signature.calling_convention
        ));
    }
    if signature.save_registers {
        lowerings
            .push("Borland __saveregs attribute omitted from portable C declarator".to_owned());
    }
    Some(CDeclarator {
        text: format!("{identifier}({parameters})"),
        identifier,
        lowerings,
    })
}

fn render_parameters(signature: &FunctionSignature, lowerings: &mut Vec<String>) -> String {
    let mut parameters = signature
        .parameters
        .iter()
        .enumerate()
        .map(|(index, ty)| render_declaration(ty, &format!("param_{}", index + 1), lowerings))
        .collect::<Vec<_>>();
    if signature.variadic {
        if parameters.is_empty() {
            parameters.push("int borland_vararg_anchor".to_owned());
            lowerings.push(
                "parameterless C++ variadic list needs a synthetic named parameter in ISO C"
                    .to_owned(),
            );
        }
        parameters.push("...".to_owned());
    } else if parameters.is_empty() {
        parameters.push("void".to_owned());
    }
    parameters.join(", ")
}

#[allow(clippy::too_many_lines)] // One exhaustive dispatch preserves declarator precedence.
fn render_declaration(ty: &Type, name: &str, lowerings: &mut Vec<String>) -> String {
    match ty {
        Type::Unknown => {
            lowerings.push("unknown BCC32 type lowered to void pointer".to_owned());
            join_type_and_name("void *", name)
        }
        Type::AnonymousOrEmpty | Type::KnownAnonymousOrEmpty { .. } => {
            lowerings.push("anonymous/empty BCC32 type lowered to void pointer".to_owned());
            join_type_and_name("void *", name)
        }
        Type::Primitive { primitive } => {
            match primitive {
                PrimitiveType::Wchar => {
                    lowerings.push("Borland 16-bit wchar_t lowered to unsigned short".to_owned());
                }
                PrimitiveType::Int64 => {
                    lowerings.push("Borland __int64 lowered to ISO C long long".to_owned());
                }
                PrimitiveType::InternalUr => {
                    lowerings.push(
                        "internal BCC32 terminal type lowered to portable C void pointer"
                            .to_owned(),
                    );
                    return join_type_and_name("void *", name);
                }
                _ => {}
            }
            join_type_and_name(render_primitive(*primitive), name)
        }
        Type::Named {
            name: scope,
            provenance: _,
            ..
        } => {
            lowerings.push(format!(
                "C++ named type {} lowered to void pointer",
                render_scope(scope)
            ));
            join_type_and_name("void *", name)
        }
        Type::LocalNamed {
            name: local_name, ..
        } => {
            lowerings.push(format!(
                "C++ local type {local_name} lowered to void pointer"
            ));
            join_type_and_name("void *", name)
        }
        Type::Qualified { qualifiers, ty }
        | Type::ParameterQualified { qualifiers, ty }
        | Type::ExplicitParameter { qualifiers, ty, .. }
        | Type::ParameterBackReference { qualifiers, ty, .. } => {
            if let Type::Pointer {
                ty,
                indirection_family,
                ..
            } = ty.as_ref()
            {
                record_indirection_family(*indirection_family, lowerings);
                let pointer = format!(
                    "*{}{}{}",
                    if qualifiers.is_const { " const" } else { "" },
                    if qualifiers.is_volatile {
                        " volatile"
                    } else {
                        ""
                    },
                    if qualifiers == &CvQualifiers::default() {
                        ""
                    } else {
                        " "
                    }
                );
                return render_pointer_target(ty, &format!("{pointer}{name}"), lowerings);
            }
            let declaration = render_declaration(ty, name, lowerings);
            format!(
                "{}{}{}",
                if qualifiers.is_const { "const " } else { "" },
                if qualifiers.is_volatile {
                    "volatile "
                } else {
                    ""
                },
                declaration
            )
        }
        Type::Signedness { signedness, ty } => format!(
            "{} {}",
            match signedness {
                Signedness::Signed => "signed",
                Signedness::Unsigned => "unsigned",
            },
            render_declaration(ty, name, lowerings)
        ),
        Type::Pointer {
            ty,
            indirection_family,
            ..
        } => {
            record_indirection_family(*indirection_family, lowerings);
            if matches!(ty.as_ref(), Type::Named { .. }) {
                lowerings.push("pointer to C++ named type lowered to void pointer".to_owned());
                return join_type_and_name("void *", name);
            }
            render_pointer_target(ty, &format!("*{name}"), lowerings)
        }
        Type::Reference {
            ty,
            indirection_family,
            ..
        } => {
            record_indirection_family(*indirection_family, lowerings);
            lowerings.push("C++ reference lowered to C pointer".to_owned());
            if matches!(ty.as_ref(), Type::Named { .. }) {
                return join_type_and_name("void *", name);
            }
            render_pointer_target(ty, &format!("*{name}"), lowerings)
        }
        Type::Array { dimensions, ty } => {
            let mut declarator = name.to_owned();
            for dimension in dimensions {
                declarator.push('[');
                if let Some(dimension) = dimension {
                    declarator.push_str(&dimension.to_string());
                }
                declarator.push(']');
            }
            render_declaration(ty, &declarator, lowerings)
        }
        Type::Function {
            return_type,
            parameters,
            variadic,
            calling_convention,
            save_registers,
            ..
        } => {
            if *calling_convention != CallingConvention::Cdecl || *save_registers {
                lowerings.push("Borland nested-function attributes omitted".to_owned());
            }
            let nested = FunctionSignature {
                parameters: parameters.clone(),
                variadic: *variadic,
                calling_convention: CallingConvention::Cdecl,
                qualifiers: CvQualifiers::default(),
                save_registers: false,
            };
            let declarator = format!("{name}({})", render_parameters(&nested, lowerings));
            render_declaration(return_type, &declarator, lowerings)
        }
        Type::MemberPointer { .. } => {
            lowerings.push("C++ member pointer lowered to void pointer".to_owned());
            join_type_and_name("void *", name)
        }
        Type::Closure { ty, .. } => {
            lowerings
                .push("Borland __closure wrapper omitted from portable C declarator".to_owned());
            render_declaration(ty, name, lowerings)
        }
        Type::InternalIdentityValue { .. } => {
            lowerings.push("internal BCC32 identity type lowered to void pointer".to_owned());
            join_type_and_name("void *", name)
        }
    }
}

fn render_pointer_target(ty: &Type, pointer: &str, lowerings: &mut Vec<String>) -> String {
    if let Some(declaration) = render_opaque_pointee(ty, pointer, lowerings) {
        return declaration;
    }
    let pointer = if matches!(ty, Type::Array { .. } | Type::Function { .. }) {
        format!("({pointer})")
    } else {
        pointer.to_owned()
    };
    render_declaration(ty, &pointer, lowerings)
}

/// A named type behind a pointer or reference is `void` carrying its own
/// qualifiers: the pointer already supplies the one level of indirection that
/// a by-value named type is lowered to. Without this, `const T *` came out as
/// `const void **` and `T *const` as `void **const`.
fn render_opaque_pointee(ty: &Type, pointer: &str, lowerings: &mut Vec<String>) -> Option<String> {
    let mut cv = CvQualifiers::default();
    let mut current = ty;
    loop {
        match current {
            Type::Qualified { qualifiers, ty }
            | Type::ParameterQualified { qualifiers, ty }
            | Type::ExplicitParameter { qualifiers, ty, .. }
            | Type::ParameterBackReference { qualifiers, ty, .. } => {
                cv.is_const |= qualifiers.is_const;
                cv.is_volatile |= qualifiers.is_volatile;
                current = ty;
            }
            Type::Named { name, .. } => {
                lowerings.push(format!(
                    "C++ named type {} lowered to void pointer",
                    render_scope(name)
                ));
                break;
            }
            Type::LocalNamed { name, .. } => {
                lowerings.push(format!("C++ local type {name} lowered to void pointer"));
                break;
            }
            _ => return None,
        }
    }
    Some(format!(
        "{}{}void {pointer}",
        if cv.is_const { "const " } else { "" },
        if cv.is_volatile { "volatile " } else { "" },
    ))
}

fn record_indirection_family(family: IndirectionFamily, lowerings: &mut Vec<String>) {
    if family != IndirectionFamily::Kind11 {
        lowerings.push(format!(
            "Borland compiler indirection {family:?} lowered to an ordinary C pointer"
        ));
    }
}

fn join_type_and_name(ty: &str, name: &str) -> String {
    if ty.ends_with('*') {
        format!("{ty}{name}")
    } else {
        format!("{ty} {name}")
    }
}

fn render_primitive(primitive: PrimitiveType) -> &'static str {
    match primitive {
        PrimitiveType::Void => "void",
        PrimitiveType::Char => "char",
        PrimitiveType::Wchar => "unsigned short",
        PrimitiveType::Short => "short",
        PrimitiveType::Int => "int",
        PrimitiveType::Long => "long",
        PrimitiveType::Float => "float",
        PrimitiveType::Double => "double",
        PrimitiveType::LongDouble => "long double",
        PrimitiveType::Int64 => "long long",
        PrimitiveType::Bool => "_Bool",
        PrimitiveType::InternalUr => "void *",
        PrimitiveType::Ellipsis => "...",
        PrimitiveType::Signed => "signed int",
        PrimitiveType::Unsigned => "unsigned int",
    }
}

fn render_scope(scope: &[ScopeComponent]) -> String {
    scope
        .iter()
        .map(crate::render::render_scope_component)
        .collect::<Vec<_>>()
        .join("::")
}

fn collision_resistant_identifier(qualified_name: &str, symbol: &BorlandSymbol) -> String {
    let mut base = sanitize_identifier(qualified_name);
    let semantic = encode(symbol).unwrap_or_else(|_| render(symbol));
    let digest = Sha256::digest(semantic.as_bytes());
    base.push('_');
    for byte in &digest[..4] {
        let _ = write!(base, "{byte:02x}");
    }
    base
}

fn sanitize_identifier(name: &str) -> String {
    let mut output = String::new();
    let mut previous_was_underscore = false;
    for character in name.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            output.push(character);
            previous_was_underscore = character == '_';
        } else if !previous_was_underscore {
            output.push('_');
            previous_was_underscore = true;
        }
    }
    while output.ends_with('_') {
        output.pop();
    }
    if output.is_empty() {
        output.push_str("borland_function");
    } else if output.as_bytes()[0].is_ascii_digit() {
        output.insert(0, '_');
    }
    let reserved = output.starts_with("__")
        || output
            .as_bytes()
            .get(0..2)
            .is_some_and(|prefix| prefix[0] == b'_' && prefix[1].is_ascii_uppercase());
    if reserved {
        output.insert_str(0, "borland");
    }
    output
}
