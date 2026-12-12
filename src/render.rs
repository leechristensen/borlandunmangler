use std::fmt::Write as _;

use crate::{
    BorlandSymbol, CallingConvention, ClosureFlavor, CvQualifiers, DecoratedSymbol,
    FunctionSignature, IndirectionFamily, Operator, PrimitiveType, ScopeComponent, Signedness,
    SymbolEntity, SymbolName, TemplateArgument, Type,
};

thread_local! {
    static ILINK_MAP_STYLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn ilink_map_style() -> bool {
    ILINK_MAP_STYLE.with(std::cell::Cell::get)
}

/// Renders in ilink32's MAP-file style: a constructor or destructor is named
/// by the text after the last `::` of its class (so `Box<A::B>::~B>`), and cv
/// flags on a pointer or reference come first (`const T*` for `T* const`).
pub(crate) fn render_symbol_ilink_map(symbol: &BorlandSymbol) -> String {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ILINK_MAP_STYLE.with(|flag| flag.set(false));
        }
    }
    ILINK_MAP_STYLE.with(|flag| flag.set(true));
    let _reset = Reset;
    render_symbol(symbol)
}

pub(crate) fn render_symbol(symbol: &BorlandSymbol) -> String {
    match symbol {
        BorlandSymbol::Undecorated { text } => text.clone(),
        BorlandSymbol::RawExceptionHelperIdentifier { .. } => crate::encode(symbol)
            .unwrap_or_else(|error| format!("<invalid-exception-helper: {error}>")),
        BorlandSymbol::UnscopedAtIdentifier { identifier } => format!("@{identifier}"),
        BorlandSymbol::LegacyLinkerName { .. }
        | BorlandSymbol::AddressDerivedLinkerLabel { .. }
        | BorlandSymbol::CurrentFunctionSerialLinkerName { .. } => {
            crate::encode(symbol).unwrap_or_else(|error| format!("<invalid-linker-name: {error}>"))
        }
        BorlandSymbol::CompilerShortened {
            retained_prefix,
            digest,
            ..
        } => format!("{retained_prefix}...<{digest}>"),
        BorlandSymbol::FrontendTruncated {
            retained_spelling, ..
        } => {
            format!("{retained_spelling}...<frontend-truncated>")
        }
        BorlandSymbol::Decorated(symbol) => render_decorated(symbol),
    }
}

pub(crate) fn render_function_identity(symbol: &DecoratedSymbol) -> (String, String, Vec<String>) {
    let function_name = render_symbol_name(symbol);
    let scope = symbol
        .scope
        .iter()
        .map(render_scope_component)
        .collect::<Vec<_>>();
    let qualified_name = if scope.is_empty() {
        function_name.clone()
    } else {
        format!("{}::{function_name}", scope.join("::"))
    };
    (function_name, qualified_name, scope)
}

fn render_symbol_name(symbol: &DecoratedSymbol) -> String {
    let mut name = render_name(&symbol.name, &symbol.scope);
    if let Some(discriminator) = &symbol.name_discriminator {
        let _ = write!(name, "[borland#{discriminator}]");
    }
    name
}

fn render_decorated(symbol: &DecoratedSymbol) -> String {
    match &symbol.entity {
        SymbolEntity::TypedDescriptor {
            described_type,
            qualifiers,
            flavor,
        } => {
            let mut rendered_type = String::new();
            if qualifiers.is_const {
                rendered_type.push_str("const ");
            }
            if qualifiers.is_volatile {
                rendered_type.push_str("volatile ");
            }
            rendered_type.push_str(&render_type(described_type));
            let output = format!(
                "{}[{rendered_type}]",
                match flavor {
                    crate::DescriptorFlavor::Type => "__tpdsc__",
                    crate::DescriptorFlavor::Published => "__ppdsc__",
                }
            );
            output
        }
        SymbolEntity::VirtualThunk {
            format_version,
            calling_convention,
            owner_adjustment,
            symbol_adjustment,
            parameter_adjustment,
        } => format!(
            "__vc{format_version}$thunk__[calling_convention={calling_convention:?},owner_adjustment={owner_adjustment:#x},symbol_adjustment={symbol_adjustment:#x},parameter_adjustment={parameter_adjustment:#x}]"
        ),
        SymbolEntity::EmptyPrefixWrapper { wrapped } => {
            let mut output = String::from("__bcc32_empty_prefix_wrapper__[");
            output.push_str(&render_scope(&symbol.scope));
            if !symbol.scope.is_empty() {
                output.push_str("::");
            }
            output.push_str(&render_symbol_name(symbol));
            if let SymbolEntity::Function(signature) = wrapped.as_ref() {
                output.push_str(&render_signature(signature));
            }
            output.push(']');
            output
        }
        SymbolEntity::TemplateStaticDataHelper { flavor, wrapped } => {
            let mut output = format!("__template_static_init_{flavor:?}__[");
            output.push_str(&render_scope(&symbol.scope));
            if !symbol.scope.is_empty() {
                output.push_str("::");
            }
            output.push_str(&render_symbol_name(symbol));
            if let SymbolEntity::Function(signature) = wrapped.as_ref() {
                output.push_str(&render_signature(signature));
            }
            output.push(']');
            output
        }
        SymbolEntity::Data
        | SymbolEntity::AnonymousCompilerSlot { .. }
        | SymbolEntity::Function(_) => {
            let mut output = render_scope(&symbol.scope);
            if !output.is_empty() {
                output.push_str("::");
            }
            output.push_str(&render_symbol_name(symbol));
            if let SymbolEntity::Function(signature) = &symbol.entity {
                output.push_str(&render_signature(signature));
            }
            output
        }
    }
}

fn render_name(name: &SymbolName, scope: &[ScopeComponent]) -> String {
    match name {
        SymbolName::Identifier { name } | SymbolName::CompilerGeneratedIdentifier { name } => {
            name.clone()
        }
        SymbolName::Template { name, arguments } => format!(
            "{}<{}>",
            name,
            arguments
                .iter()
                .map(render_template_argument)
                .collect::<Vec<_>>()
                .join(",")
        ),
        SymbolName::Constructor => ctor_dtor_leaf(scope),
        SymbolName::Destructor => format!("~{}", ctor_dtor_leaf(scope)),
        SymbolName::Operator { operator } => format!("operator {}", render_operator(*operator)),
        SymbolName::Conversion { target } => format!("operator {}", render_type(target)),
        SymbolName::AnonymousCompilerSlot { .. } => String::new(),
        SymbolName::TypedDescriptor => "__tpdsc__".to_owned(),
        SymbolName::VirtualThunk => "__vc1$thunk__".to_owned(),
    }
}

fn ctor_dtor_leaf(scope: &[ScopeComponent]) -> String {
    let leaf = scope.last().map(render_class_leaf).unwrap_or_default();
    if ilink_map_style()
        && let Some((_, tail)) = leaf.rsplit_once("::")
    {
        return tail.to_owned();
    }
    leaf
}

fn render_class_leaf(component: &ScopeComponent) -> String {
    if let ScopeComponent::LocalScope { class_name, .. } = component {
        class_name.clone()
    } else {
        render_scope_component(component)
    }
}

fn render_signature(signature: &FunctionSignature) -> String {
    let mut output = render_arguments(&signature.parameters, signature.variadic);
    render_cv_suffix(&mut output, signature.qualifiers);
    render_calling_convention_suffix(
        &mut output,
        signature.calling_convention,
        signature.save_registers,
    );
    output
}

fn render_scope(scope: &[ScopeComponent]) -> String {
    scope
        .iter()
        .map(render_scope_component)
        .collect::<Vec<_>>()
        .join("::")
}

pub(crate) fn render_scope_component(component: &ScopeComponent) -> String {
    match component {
        ScopeComponent::GlobalNamespace => String::new(),
        ScopeComponent::EmptyIdentifier => "<empty-identifier>".to_owned(),
        ScopeComponent::Identifier { name }
        | ScopeComponent::CompilerGeneratedIdentifier { name } => name.clone(),
        ScopeComponent::Template { name, arguments } => format!(
            "{}<{}>",
            name,
            arguments
                .iter()
                .map(render_template_argument)
                .collect::<Vec<_>>()
                .join(",")
        ),
        ScopeComponent::LocalScope {
            discriminator,
            function_scope,
            function_name,
            function_signature,
            class_name,
            ..
        } => {
            let mut enclosing = render_scope(function_scope);
            if !enclosing.is_empty() {
                enclosing.push_str("::");
            }
            enclosing.push_str(&render_name(function_name, function_scope));
            format!(
                "{enclosing}{}::{class_name}[borland#{discriminator}]",
                render_signature(function_signature)
            )
        }
    }
}

fn render_template_argument(argument: &TemplateArgument) -> String {
    match argument {
        TemplateArgument::UnsupportedCompilerValue { compiler_kind, .. } => compiler_kind
            .map_or_else(
                || "<unsupported-compiler-value>".to_owned(),
                |kind| format!("<unsupported-compiler-value-kind-{kind}>"),
            ),
        TemplateArgument::Type { ty } => render_type(ty),
        TemplateArgument::Integral { value, .. } => value.clone(),
        TemplateArgument::WideIntegral { value, .. } => match value {
            crate::WideIntegralValue::ProducerKnownRaw { raw_value } => raw_value.to_string(),
            crate::WideIntegralValue::EmittedUnknownRaw { digits } => digits.clone(),
        },
        TemplateArgument::GlobalAddress { name, .. } => {
            format!("&{}", render_scope_component(name))
        }
        TemplateArgument::MemberAddress { owner, member, .. } => {
            format!(
                "&{}::{}",
                render_scope_component(owner),
                render_scope_component(member)
            )
        }
    }
}

/// Proof: TDUMP type renderer `0x004170cc`.
#[allow(clippy::too_many_lines)]
pub(crate) fn render_type(ty: &Type) -> String {
    match ty {
        Type::Unknown => "<unknown>".to_owned(),
        Type::AnonymousOrEmpty | Type::KnownAnonymousOrEmpty { .. } => {
            "<anonymous-or-empty>".to_owned()
        }
        Type::InternalIdentityValue { identity_value, .. } => {
            format!("<internal-type-0x1c:{identity_value}>")
        }
        Type::Primitive { primitive } => render_primitive(*primitive).to_owned(),
        Type::Named { name, .. } => render_scope(name),
        Type::LocalNamed {
            name,
            discriminator,
            function_scope,
            function_name,
            function_signature,
        } => format!(
            "{name} [local#{discriminator} in {}{}]",
            if function_scope.is_empty() {
                String::new()
            } else {
                format!("{}::", render_scope(function_scope))
            },
            render_local_function_identity(function_name, function_signature)
        ),
        Type::Qualified { qualifiers, ty }
        | Type::ParameterQualified { qualifiers, ty }
        | Type::ExplicitParameter { qualifiers, ty, .. }
        | Type::ParameterBackReference { qualifiers, ty, .. } => {
            if matches!(ty.as_ref(), Type::Pointer { .. } | Type::Reference { .. })
                && !ilink_map_style()
            {
                let mut output = render_type(ty);
                render_cv_suffix(&mut output, *qualifiers);
                return output;
            }
            let mut output = String::new();
            if qualifiers.is_const {
                output.push_str("const ");
            }
            if qualifiers.is_volatile {
                output.push_str("volatile ");
            }
            output.push_str(&render_type(ty));
            output
        }
        Type::Signedness { signedness, ty } => format!(
            "{} {}",
            match signedness {
                Signedness::Signed => "signed",
                Signedness::Unsigned => "unsigned",
            },
            render_type(ty)
        ),
        Type::Pointer {
            ty,
            indirection_family,
            ..
        } => render_indirect(ty, *indirection_family, "*"),
        Type::Reference {
            ty,
            indirection_family,
            ..
        } => render_indirect(ty, *indirection_family, "&"),
        Type::Array { dimensions, ty } => {
            let mut output = render_type(ty);
            for dimension in dimensions {
                output.push('[');
                if let Some(dimension) = dimension {
                    output.push_str(&dimension.to_string());
                }
                output.push(']');
            }
            output
        }
        Type::Function {
            return_type,
            parameters,
            variadic,
            calling_convention,
            save_registers,
            ..
        } => {
            let mut output = render_type(return_type);
            if *calling_convention != CallingConvention::Cdecl {
                output.push(' ');
                output.push_str(render_calling_convention(*calling_convention));
            }
            if *save_registers {
                output.push_str(" __saveregs");
            }
            output.push_str(&render_arguments(parameters, *variadic));
            output
        }
        Type::MemberPointer { class, ty, .. } => {
            if let Type::Qualified { qualifiers, ty } = ty.as_ref()
                && let Type::Function {
                    return_type,
                    parameters,
                    variadic,
                    calling_convention,
                    save_registers,
                    ..
                } = ty.as_ref()
            {
                let mut output = render_type(return_type);
                output.push('(');
                output.push_str(&render_scope(class));
                output.push_str("::*)");
                output.push_str(&render_arguments(parameters, *variadic));
                render_cv_suffix(&mut output, *qualifiers);
                render_calling_convention_suffix(&mut output, *calling_convention, *save_registers);
                return output;
            }
            if let Type::Function {
                return_type,
                parameters,
                variadic,
                calling_convention,
                save_registers,
                ..
            } = ty.as_ref()
            {
                let mut output = render_type(return_type);
                output.push('(');
                output.push_str(&render_scope(class));
                output.push_str("::*)");
                output.push_str(&render_arguments(parameters, *variadic));
                render_calling_convention_suffix(&mut output, *calling_convention, *save_registers);
                output
            } else {
                format!("{} {}::*", render_type(ty), render_scope(class))
            }
        }
        Type::Closure { flavor, ty, .. } => format!(
            "{} __closure {}",
            match flavor {
                ClosureFlavor::Near => "near",
                ClosureFlavor::Far => "far",
            },
            render_type(ty)
        ),
    }
}

fn render_local_function_identity(name: &SymbolName, signature: &FunctionSignature) -> String {
    let name = match name {
        SymbolName::Identifier { name } | SymbolName::CompilerGeneratedIdentifier { name } => {
            name.clone()
        }
        SymbolName::Template { name, arguments } => format!(
            "{}<{}>",
            name,
            arguments
                .iter()
                .map(render_template_argument)
                .collect::<Vec<_>>()
                .join(",")
        ),
        SymbolName::Constructor => "<constructor>".to_owned(),
        SymbolName::Destructor => "<destructor>".to_owned(),
        SymbolName::Operator { operator } => format!("operator{}", render_operator(*operator)),
        SymbolName::Conversion { target } => format!("operator {}", render_type(target)),
        SymbolName::AnonymousCompilerSlot { index, .. } => {
            index.map_or_else(|| "<anonymous>".to_owned(), |value| value.to_string())
        }
        SymbolName::TypedDescriptor => "<typed-descriptor>".to_owned(),
        SymbolName::VirtualThunk => "<virtual-thunk>".to_owned(),
    };
    format!(
        "{name}{}",
        render_arguments(&signature.parameters, signature.variadic)
    )
}

fn render_indirect(ty: &Type, _family: IndirectionFamily, symbol: &str) -> String {
    let family = "";
    if let Type::Function {
        return_type,
        parameters,
        variadic,
        calling_convention,
        save_registers,
        ..
    } = ty
    {
        let mut output = render_type(return_type);
        output.push('(');
        output.push_str(family.trim_start());
        output.push_str(symbol);
        output.push(')');
        output.push_str(&render_arguments(parameters, *variadic));
        render_calling_convention_suffix(&mut output, *calling_convention, *save_registers);
        output
    } else {
        format!("{}{family}{symbol}", render_type(ty))
    }
}

fn render_arguments(parameters: &[Type], variadic: bool) -> String {
    let mut items = parameters.iter().map(render_type).collect::<Vec<_>>();
    if variadic {
        items.push("...".to_owned());
    }
    format!("({})", items.join(","))
}

fn render_cv_suffix(output: &mut String, qualifiers: CvQualifiers) {
    if qualifiers.is_const {
        output.push_str(" const");
    }
    if qualifiers.is_volatile {
        output.push_str(" volatile");
    }
}

fn render_calling_convention_suffix(
    output: &mut String,
    convention: CallingConvention,
    save_registers: bool,
) {
    if convention != CallingConvention::Cdecl {
        output.push(' ');
        output.push_str(render_calling_convention(convention));
    }
    if save_registers {
        output.push_str(" __saveregs");
    }
}

fn render_calling_convention(convention: CallingConvention) -> &'static str {
    match convention {
        CallingConvention::Cdecl => "__cdecl",
        CallingConvention::Pascal => "__pascal",
        CallingConvention::Fastcall => "__fastcall",
        CallingConvention::Fortran => "__fortran",
        CallingConvention::Stdcall => "__stdcall",
        CallingConvention::Syscall => "__syscall",
        CallingConvention::Interrupt => "__interrupt",
    }
}

fn render_primitive(primitive: PrimitiveType) -> &'static str {
    match primitive {
        PrimitiveType::Void => "void",
        PrimitiveType::Char => "char",
        PrimitiveType::Wchar => "wchar_t",
        PrimitiveType::Short => "short",
        PrimitiveType::Int => "int",
        PrimitiveType::Long => "long",
        PrimitiveType::Float => "float",
        PrimitiveType::Double => "double",
        PrimitiveType::LongDouble => "long double",
        PrimitiveType::Int64 => "__int64",
        PrimitiveType::Bool => "bool",
        PrimitiveType::InternalUr => "<bcc32-internal-ur>",
        PrimitiveType::Ellipsis => "...",
        PrimitiveType::Signed => "signed",
        PrimitiveType::Unsigned => "unsigned",
    }
}

fn render_operator(operator: Operator) -> &'static str {
    match operator {
        Operator::Add => "+",
        Operator::AddressOf | Operator::BitAnd => "&",
        Operator::Assign => "=",
        Operator::LogicalAnd => "&&",
        Operator::LogicalOr => "||",
        Operator::Call | Operator::FunctionCall => "()",
        Operator::Comma => ",",
        Operator::Complement => "~",
        Operator::Decrement => "--",
        Operator::Delete => "delete",
        Operator::Divide => "/",
        Operator::Equal => "==",
        Operator::GreaterEqual => ">=",
        Operator::Greater => ">",
        Operator::Increment => "++",
        Operator::Dereference | Operator::Multiply => "*",
        Operator::LessEqual => "<=",
        Operator::ShiftLeft => "<<",
        Operator::Less => "<",
        Operator::Modulo => "%",
        Operator::NotEqual => "!=",
        Operator::New => "new",
        Operator::LogicalNot => "!",
        Operator::BitOr => "|",
        Operator::AndAssign => "&=",
        Operator::DivideAssign => "/=",
        Operator::ShiftLeftAssign => "<<=",
        Operator::SubtractAssign => "-=",
        Operator::ModuloAssign => "%=",
        Operator::MultiplyAssign => "*=",
        Operator::OrAssign => "|=",
        Operator::AddAssign => "+=",
        Operator::ShiftRightAssign => ">>=",
        Operator::ShiftRight => ">>",
        Operator::XorAssign => "^=",
        Operator::Subtract => "-",
        Operator::Subscript => "[]",
        Operator::BitXor => "^",
        Operator::Arrow => "->",
        Operator::ArrowMember => "->*",
        Operator::NewArray => "new[]",
        Operator::DeleteArray => "delete[]",
    }
}
