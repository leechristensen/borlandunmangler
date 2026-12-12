use borlandunmangler::{
    BorlandSymbol, CallingConvention, ClosureFlavor, ClosureIdentity, CvQualifiers,
    DecoratedSymbol, FunctionSignature, IndirectionFamily, MemberPointerIdentity, PrimitiveType,
    ScopeComponent, Signedness, SymbolEntity, SymbolName, Type, encode,
};

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

fn pointer(ty: Type) -> Type {
    Type::Pointer {
        ty: Box::new(ty),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    }
}

fn callback(parameter: Type, return_type: Type) -> Type {
    pointer(Type::Function {
        return_type: Box::new(return_type),
        parameters: vec![parameter],
        variadic: false,
        calling_convention: CallingConvention::Fastcall,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    })
}

fn function(name: &str, parameters: Vec<Type>) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: name.to_owned(),
        },
        entity: SymbolEntity::Function(FunctionSignature {
            parameters,
            variadic: false,
            calling_convention: CallingConvention::Cdecl,
            qualifiers: CvQualifiers::default(),
            save_registers: false,
        }),
    })
}

fn owner() -> Vec<ScopeComponent> {
    vec![ScopeComponent::Identifier {
        name: "Owner".to_owned(),
    }]
}

fn member(ty: Type, producer_key: u64) -> Type {
    Type::MemberPointer {
        class: owner(),
        ty: Box::new(ty),
        identity: MemberPointerIdentity::Known {
            producer_key,
            qualifier_bits: 0,
        },
    }
}

fn closure(ty: Type, metadata_word: u16, metadata_byte: u8) -> Type {
    Type::Closure {
        flavor: ClosureFlavor::Near,
        ty: Box::new(ty),
        identity: ClosureIdentity::Known {
            metadata_word,
            metadata_byte,
            has_ignored_leading_parameter: false,
        },
    }
}

#[test]
fn member_pointer_children_use_compiler_type_equivalence() {
    let signed_int = Type::Signedness {
        signedness: Signedness::Signed,
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    assert_eq!(
        encode(&function(
            "member_signed_alias",
            vec![
                member(signed_int, 1),
                member(primitive(PrimitiveType::Int), 1)
            ]
        ))
        .unwrap(),
        "@member_signed_alias$qM5Ownerit1"
    );

    let plain = Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Void)),
        parameters: vec![pointer(primitive(PrimitiveType::Int))],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    };
    let parameter_const = Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Void)),
        parameters: vec![Type::ParameterQualified {
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
            ty: Box::new(pointer(primitive(PrimitiveType::Int))),
        }],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    };
    assert_eq!(
        encode(&function(
            "member_function_param_cv",
            vec![member(plain, 2), member(parameter_const, 2)]
        ))
        .unwrap(),
        "@member_function_param_cv$qM5Ownerqpi$vt1"
    );
}

#[test]
fn closure_children_use_compiler_function_shape_equivalence() {
    let plain_parameter = callback(
        pointer(primitive(PrimitiveType::Int)),
        primitive(PrimitiveType::Void),
    );
    let const_parameter = callback(
        Type::ParameterQualified {
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
            ty: Box::new(pointer(primitive(PrimitiveType::Int))),
        },
        primitive(PrimitiveType::Void),
    );
    assert_eq!(
        encode(&function(
            "closure_param_cv",
            vec![
                closure(plain_parameter, 3, 4),
                closure(const_parameter, 3, 4),
            ]
        ))
        .unwrap(),
        "@closure_param_cv$qynpqqrpi$vt1"
    );

    let signed_return = Type::Signedness {
        signedness: Signedness::Signed,
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    let signed = callback(primitive(PrimitiveType::Int), signed_return);
    let plain = callback(primitive(PrimitiveType::Int), primitive(PrimitiveType::Int));
    assert_eq!(
        encode(&function(
            "closure_signed_return",
            vec![closure(signed, 5, 6), closure(plain, 5, 6)]
        ))
        .unwrap(),
        "@closure_signed_return$qynpqqri$it1"
    );
}

#[test]
fn hidden_identity_must_be_known_and_equal_before_inference() {
    let unknown_member = Type::MemberPointer {
        class: owner(),
        ty: Box::new(primitive(PrimitiveType::Int)),
        identity: MemberPointerIdentity::UnknownFromMangledBytes,
    };
    assert_eq!(
        encode(&function(
            "unknown_member",
            vec![unknown_member.clone(), unknown_member]
        ))
        .unwrap(),
        "@unknown_member$qM5OwneriM5Owneri"
    );

    let first = closure(
        callback(
            primitive(PrimitiveType::Int),
            primitive(PrimitiveType::Void),
        ),
        1,
        2,
    );
    let second = closure(
        callback(
            primitive(PrimitiveType::Int),
            primitive(PrimitiveType::Void),
        ),
        1,
        3,
    );
    assert_eq!(
        encode(&function("different_closure_identity", vec![first, second])).unwrap(),
        "@different_closure_identity$qynpqqri$vynpqqri$v"
    );
}
