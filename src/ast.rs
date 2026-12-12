use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BorlandSymbol {
    Undecorated {
        text: String,
    },
    /// Non-C++ exception-backend helper emitted directly by
    /// `createExceptionHelperIdentifier` (`0x00443b7c`).
    RawExceptionHelperIdentifier {
        tag: ExceptionHelperTag,
        serial: u32,
        identifier: String,
        provenance: RawExceptionHelperProvenance,
    },
    /// Provenance-neutral `@identifier`: either an unscoped C++ data name or a
    /// legacy C/linker decoration. The bytes do not distinguish the producer.
    UnscopedAtIdentifier {
        identifier: String,
    },
    /// Raw/legacy linker spelling reconstructed with explicit compiler-context
    /// provenance. Ordinary byte parsing never infers this producer.
    LegacyLinkerName {
        identifier: String,
        prefix: LegacyLinkerPrefix,
        case: LegacyLinkerCase,
        /// Alternate object alias decoration: BCC32 emits slots * 4 bytes.
        parameter_slots: Option<u32>,
        provenance: LinkerNameProvenance,
    },
    /// Text-backend symbol-class-4 label: `$` plus eight address nibbles.
    AddressDerivedLinkerLabel {
        address: u32,
        provenance: LinkerNameProvenance,
    },
    /// Compiler metadata name: decimal serial immediately followed by another
    /// semantically constructed linker name.
    CurrentFunctionSerialLinkerName {
        serial: u32,
        linker_name: Box<BorlandSymbol>,
        provenance: LinkerNameProvenance,
    },
    CompilerShortened {
        retained_prefix: String,
        digest: String,
        provenance: ShortenedNameProvenance,
    },
    /// Irreversible 251-byte frontend truncation with provenance asserted by an
    /// external compiler/build record; byte parsing never infers this variant.
    FrontendTruncated {
        retained_spelling: String,
        provenance: FrontendTruncationProvenance,
    },
    Decorated(DecoratedSymbol),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyLinkerPrefix {
    #[default]
    None,
    Underscore,
    At,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyLinkerCase {
    #[default]
    Preserve,
    LowercaseAscii,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkerNameProvenance {
    Bcc32LegacyEmitter,
    Bcc32AlternateAliasBuilder,
    Bcc32TextAddressLabel,
    Bcc32CurrentFunctionMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoratedSymbol {
    #[serde(default)]
    pub legacy_uppercase: bool,
    pub scope: Vec<ScopeComponent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_discriminator: Option<String>,
    pub name: SymbolName,
    pub entity: SymbolEntity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScopeComponent {
    /// Explicit empty `@` scope emitted by BCC32 for selected runtime helpers.
    GlobalNamespace,
    /// Null or `g_emptyIdentifierKind` passed directly to the identifier
    /// emitter. Unlike `GlobalNamespace`, this emits no scope semantics.
    EmptyIdentifier,
    Identifier {
        name: String,
    },
    /// BCC32-internal identifier spelling, which may contain `$`.
    CompilerGeneratedIdentifier {
        name: String,
    },
    Template {
        name: String,
        arguments: Vec<TemplateArgument>,
    },
    LocalScope {
        discriminator: String,
        function_scope: Vec<ScopeComponent>,
        function_name: SymbolName,
        function_signature: FunctionSignature,
        class_name: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SymbolName {
    Identifier {
        name: String,
    },
    /// BCC32-internal identifier containing extension bytes such as `$`.
    CompilerGeneratedIdentifier {
        name: String,
    },
    /// Identifier record whose pointer is BCC32's template sentinel. The
    /// `%...%` spelling is synthesized from these fields, not stored raw.
    Template {
        name: String,
        arguments: Vec<TemplateArgument>,
    },
    Constructor,
    Destructor,
    Operator {
        operator: Operator,
    },
    Conversion {
        target: Type,
    },
    AnonymousCompilerSlot {
        /// RTTI-enabled output carries a decimal index; `-RT-` emits no bytes.
        index: Option<u64>,
        provenance: CompilerSlotProvenance,
    },
    TypedDescriptor,
    VirtualThunk,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SymbolEntity {
    Data,
    /// Backend wrapper produced by `mangleEncodeTemplateStaticHelper` with an
    /// empty prefix: one `@` followed by an ordinary data/function encoding.
    /// The bytes are ambiguous with a direct symbol whose first scope is empty,
    /// so ordinary parsing does not infer this producer.
    EmptyPrefixWrapper {
        wrapped: Box<SymbolEntity>,
    },
    /// Compiler helper built by `mangleEncodeTemplateStaticHelper`. The
    /// generic helper wraps the complete ordinary symbol, so exception
    /// producers may retain a function signature as well as data.
    TemplateStaticDataHelper {
        flavor: StaticDataHelperFlavor,
        wrapped: Box<SymbolEntity>,
    },
    AnonymousCompilerSlot {
        flavor: CompilerSlotFlavor,
    },
    Function(FunctionSignature),
    TypedDescriptor {
        described_type: Type,
        qualifiers: CvQualifiers,
        flavor: DescriptorFlavor,
    },
    VirtualThunk {
        format_version: u8,
        /// Copied from the source function type by BCC32 `0x00452a50`.
        calling_convention: CallingConvention,
        /// Owner-derived adjustment resolved through the backend record chain.
        owner_adjustment: i32,
        /// Source-symbol adjustment, including BCC32's owner-flag correction.
        symbol_adjustment: i32,
        /// ABI parameter-layout adjustment computed from the function type.
        parameter_adjustment: i32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StaticDataHelperFlavor {
    /// The fixed `@@$cf$@...` template-static construction helper.
    Cf,
    /// Exception-backend `@_$<tag><reverse-base26-serial>$@...` helper.
    Exception {
        tag: ExceptionHelperTag,
        serial: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionHelperTag {
    Fl,
    Ch,
    Catch,
    Dc,
    Tl,
    Ect,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DescriptorFlavor {
    #[default]
    Type,
    Published,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilerSlotFlavor {
    Vsn,
    Vsf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilerSlotProvenance {
    /// An empty slot or `$vsn`/`$vsf` suffix proves the compiler producer.
    CompilerGenerated,
    /// A terminal decimal spelling is byte-identical to a literal identifier.
    NumericOrCompilerGenerated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortenedNameProvenance {
    /// The bytes only match BCC32's 251-byte prefix plus four-byte digest shape.
    DigestShape,
    /// The spelling was supplied by a direct BCC32 object-file extraction.
    Bcc32Object,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrontendTruncationProvenance {
    /// The spelling was supplied by a direct BCC32 object-file extraction.
    Bcc32Object,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawExceptionHelperProvenance {
    /// The bytes have the canonical compiler-only helper shape.
    CompilerShape,
    /// The value was observed at BCC32's non-C++ backend producer branch.
    Bcc32ExceptionBackend,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionSignature {
    pub parameters: Vec<Type>,
    pub variadic: bool,
    pub calling_convention: CallingConvention,
    pub qualifiers: CvQualifiers,
    pub save_registers: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Type {
    /// Provenance-neutral `?`: either a null type pointer or kind-zero node.
    Unknown,
    /// Provenance-neutral `0`: either kind-0x18 null-related or kind-0x17 with
    /// `g_emptyIdentifierKind`.
    AnonymousOrEmpty,
    /// Producer-known identity for one of the two compiler kinds that emit
    /// `0`. Parsed bytes use `AnonymousOrEmpty` instead.
    KnownAnonymousOrEmpty {
        compiler_kind: AnonymousOrEmptyCompilerKind,
        producer_key: u64,
    },
    Primitive {
        primitive: PrimitiveType,
    },
    Named {
        name: Vec<ScopeComponent>,
        /// A single unqualified spelling is byte-identical for an ordinary
        /// type and a local class whose compiler node has no discriminator.
        #[serde(default)]
        provenance: NamedTypeProvenance,
        /// Declaration-pointer identity used by `compilerTypesEquivalent`.
        #[serde(default)]
        identity: NamedTypeIdentity,
    },
    /// Ordinary recursive kind-0x17 local type. The identifier is length
    /// prefixed; the local identity postfix is outside that byte count.
    LocalNamed {
        name: String,
        discriminator: String,
        function_scope: Vec<ScopeComponent>,
        function_name: Box<SymbolName>,
        function_signature: FunctionSignature,
    },
    Qualified {
        qualifiers: CvQualifiers,
        ty: Box<Type>,
    },
    /// CV flags stored on a function parameter node rather than its raw type.
    /// This wrapper is valid only in a function parameter vector and is ignored
    /// by BCC32's repeated-type table.
    ParameterQualified {
        qualifiers: CvQualifiers,
        ty: Box<Type>,
    },
    /// An explicitly emitted parameter type whose bytes may hide compiler-node
    /// distinctions (for example implicit cdecl versus Pascal provenance).
    ExplicitParameter {
        qualifiers: CvQualifiers,
        ty: Box<Type>,
    },
    /// A syntactic `t1..tz` reference with its resolved semantic type.
    ParameterBackReference {
        qualifiers: CvQualifiers,
        index: u8,
        ty: Box<Type>,
    },
    Signedness {
        signedness: Signedness,
        ty: Box<Type>,
    },
    Pointer {
        ty: Box<Type>,
        indirection_family: IndirectionFamily,
        #[serde(default)]
        equality_identity: PointerTypeEqualityIdentity,
    },
    Reference {
        ty: Box<Type>,
        indirection_family: IndirectionFamily,
        #[serde(default)]
        equality_identity: PointerTypeEqualityIdentity,
    },
    Array {
        dimensions: Vec<Option<u64>>,
        ty: Box<Type>,
    },
    Function {
        /// Unlike top-level function names, encoded function types always carry
        /// `$` followed by a return type. A null compiler type is `Unknown`.
        return_type: Box<Type>,
        parameters: Vec<Type>,
        variadic: bool,
        calling_convention: CallingConvention,
        save_registers: bool,
        #[serde(default)]
        equality_identity: FunctionTypeEqualityIdentity,
    },
    MemberPointer {
        class: Vec<ScopeComponent>,
        ty: Box<Type>,
        /// Owner-declaration identity compared by `compilerTypesEquivalent` but
        /// not present in the `M<length-name>` spelling.
        #[serde(default)]
        identity: MemberPointerIdentity,
    },
    /// BCC32 type kind 0x1b, emitted as `yn` or `yf` followed by another type.
    Closure {
        flavor: ClosureFlavor,
        ty: Box<Type>,
        /// The two hidden closure-metadata fields compared before the nested
        /// function shape. They cannot be recovered from `yn`/`yf` bytes.
        #[serde(default)]
        identity: ClosureIdentity,
    },
    /// Internal compiler kind 0x1c. It participates in type equality but has
    /// no recovered source-reachable mangling production.
    InternalIdentityValue {
        identity_value: u32,
        comparison_enabled: bool,
        /// Initial `lhs == rhs` fast-path identity at `0x0043dbc8`.
        producer_key: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnonymousOrEmptyCompilerKind {
    Named17,
    NullRelated18,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NamedTypeIdentity {
    #[default]
    UnknownFromMangledBytes,
    Known {
        /// Exact compiler type-node pointer identity. This proves the initial
        /// `lhs == rhs` fast path for every named compiler kind.
        type_node_key: u64,
        compiler_kind: NamedTypeCompilerKind,
        /// Kind-0x17 template declaration identity. Distinct type nodes may
        /// compare equal only when this is present and their bindings compare
        /// equal. It is invalid for ordinary names and kind 0x18.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template_declaration_key: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedTypeCompilerKind {
    Named17,
    Related18,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PointerTypeEqualityIdentity {
    /// Mangled pointer bytes omit qualifier bits outside `0x83`.
    #[default]
    UnknownFromMangledBytes,
    Known {
        /// Only non-emitted qualifier bits are retained here.
        non_emitted_qualifier_bits: u8,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FunctionTypeEqualityIdentity {
    /// Mangled function bytes do not recover all bits in the compiler masks.
    #[default]
    UnknownFromMangledBytes,
    Known {
        /// Non-emitted bits participating in `0x7f4d`/`0xff4d` comparisons.
        non_emitted_comparison_bits: u16,
        /// Result of `compilerFunctionAllowsPrototypeMismatch` for this node
        /// under the producer's current global policy.
        prototype_mismatch_allowed: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemberPointerIdentity {
    /// Matching owner spellings alone do not prove identical compiler
    /// declaration pointers.
    #[default]
    UnknownFromMangledBytes,
    /// Producer-known owner and complete qualifier byte. Bits 0/1 must match
    /// the `x`/`w` spelling represented by the member type.
    Known {
        producer_key: u64,
        qualifier_bits: u8,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClosureIdentity {
    /// Parsed closure bytes omit both metadata comparisons.
    #[default]
    UnknownFromMangledBytes,
    /// Producer-known fields read by the kind-0x1b branch at `0x0043dbc8`.
    Known {
        metadata_word: u16,
        metadata_byte: u8,
        /// A producer-only leading parameter whose metadata equals
        /// `g_ignoredFunctionShapeParameterMetadata` is skipped by `0x0043e340`.
        has_ignored_leading_parameter: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedTypeProvenance {
    #[default]
    Ordinary,
    OrdinaryOrUndiscriminatedLocal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureFlavor {
    Near,
    Far,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndirectionFamily {
    /// Compiler type kind 0x11: `p` for pointer, `r` for reference.
    #[default]
    Kind11,
    /// Compiler type kind 0x13: `n` for pointer, `m` for reference.
    Kind13,
    /// Compiler type kind 0x14: `up` for pointer, `um` for reference.
    Kind14,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TemplateArgument {
    /// Internal non-type value kind outside the four body-producing cases.
    /// The compiler emits only the argument separator `$`; parsed bytes cannot
    /// recover which internal kind selected that default branch.
    UnsupportedCompilerValue {
        compiler_kind: Option<i16>,
        identity: UnsupportedCompilerValueIdentity,
    },
    Type {
        ty: Type,
    },
    Integral {
        ty: Type,
        value: String,
    },
    /// BCC32's `$j` branch for `__int64` non-type arguments.
    WideIntegral {
        ty: Type,
        value: WideIntegralValue,
    },
    GlobalAddress {
        ty: Type,
        /// Terminal identifier bytes emitted by `$g`.
        name: Box<ScopeComponent>,
        /// Compiler value identity used for type/back-reference equivalence but
        /// omitted from the mangled spelling.
        identity: GlobalAddressIdentity,
    },
    MemberAddress {
        ty: Type,
        owner: Box<ScopeComponent>,
        member: Box<ScopeComponent>,
        identity: MemberAddressIdentity,
    },
}

/// Producer state for BCC32's destructive `$j` decimal helper at `0x004711d8`.
///
/// The helper stops after a remainder becomes zero, so it drops trailing
/// decimal zeroes and is not injective: raw values `1`, `10`, and `100` all
/// emit `1`. Parsed nonempty bytes therefore cannot recover the producer's raw
/// value; the empty spelling is injective and recovers exact raw zero.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WideIntegralValue {
    /// Exact unsigned 64-bit field from a compiler value record. Zero emits no
    /// digits; a nonzero value emits its decimal spelling without trailing
    /// zeroes.
    ProducerKnownRaw { raw_value: u64 },
    /// Canonical nonempty digits recovered from a mangled name. The spelling
    /// never ends in zero. The raw producer value remains unknown because one
    /// or more trailing zeroes may be lost. Parsing the empty spelling instead
    /// produces `ProducerKnownRaw { raw_value: 0 }`, because only raw zero can
    /// omit every digit.
    EmittedUnknownRaw { digits: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GlobalAddressIdentity {
    /// `$g` bytes contain neither qualifying scope nor the second compiler
    /// value word, so parsing cannot safely infer equality.
    UnknownFromMangledBytes,
    /// Source/producer-known identity. `payload_discriminator` names the second
    /// word compared by `0x00473044` without claiming unrecovered offset units.
    Known {
        qualified_target: Vec<ScopeComponent>,
        payload_discriminator: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemberAddressIdentity {
    UnknownFromMangledBytes,
    Known {
        qualified_member: Vec<ScopeComponent>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnsupportedCompilerValueIdentity {
    UnknownFromMangledBytes,
    /// The two words compared for internal compiler value kind 8.
    KnownWords {
        payload_low: u32,
        payload_high: u32,
    },
    /// Producer-known value graph for a bodyless recursive compiler kind.
    /// Nodes use arena indices so deep chains and shared subgraphs remain
    /// stack-safe and do not require raw mangled spelling.
    KnownRecursiveGraph {
        root: u32,
        nodes: Vec<CompilerTemplateValueNode>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompilerTemplateValueNode {
    pub compiler_kind: i16,
    pub payload: CompilerTemplateValueNodePayload,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompilerTemplateValueNodePayload {
    /// Kind 0 returns equal without consulting either payload word.
    Kind0,
    /// Exact two-word comparison for kinds 1, 3, and 8.
    PairWords { payload_low: u32, payload_high: u32 },
    /// Exact low-word comparison for kinds 2 and 5.
    SingleWord { payload_low: u32 },
    /// Overlay used by the 21 kinds selected by the table at `0x0049b8fc`.
    Recursive {
        next: Option<u32>,
        child: Option<u32>,
    },
    /// All other nonnegative kinds return unequal in `0x00473044`.
    NeverEquivalent,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CvQualifiers {
    pub is_const: bool,
    pub is_volatile: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallingConvention {
    #[default]
    Cdecl,
    Pascal,
    Fastcall,
    Fortran,
    Stdcall,
    Syscall,
    Interrupt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimitiveType {
    Void,
    Char,
    Wchar,
    Short,
    Int,
    Long,
    Float,
    Double,
    LongDouble,
    Int64,
    Bool,
    /// Internal primitive-table kind 0x12. Its complete terminal token is `ur`.
    InternalUr,
    Ellipsis,
    Signed,
    Unsigned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signedness {
    Signed,
    Unsigned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Add,
    AddressOf,
    BitAnd,
    Assign,
    LogicalAnd,
    LogicalOr,
    Call,
    FunctionCall,
    Comma,
    Complement,
    Decrement,
    Delete,
    Divide,
    Equal,
    GreaterEqual,
    Greater,
    Increment,
    Dereference,
    LessEqual,
    ShiftLeft,
    Less,
    Modulo,
    Multiply,
    NotEqual,
    New,
    LogicalNot,
    BitOr,
    AndAssign,
    DivideAssign,
    ShiftLeftAssign,
    SubtractAssign,
    ModuloAssign,
    MultiplyAssign,
    OrAssign,
    AddAssign,
    ShiftRightAssign,
    ShiftRight,
    XorAssign,
    Subtract,
    Subscript,
    BitXor,
    Arrow,
    ArrowMember,
    NewArray,
    DeleteArray,
}
