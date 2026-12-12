# JSON output contract

`borlandunmangler --json` writes one compact JSON object per input symbol. The
current contract is schema version `19`. Consumers should inspect
`schema_version` before interpreting other derived fields.

```text
borlandunmangler --json '@outer@Base@run$qie'
```

```json
{
  "schema_version": 19,
  "ast": {
    "kind": "decorated",
    "legacy_uppercase": false,
    "scope": [
      { "kind": "identifier", "name": "outer" },
      { "kind": "identifier", "name": "Base" }
    ],
    "name": { "kind": "identifier", "name": "run" },
    "entity": {
      "kind": "function",
      "parameters": [
        { "kind": "primitive", "primitive": "int" }
      ],
      "variadic": true,
      "calling_convention": "cdecl",
      "qualifiers": {
        "is_const": false,
        "is_volatile": false
      },
      "save_registers": false
    }
  },
  "rendered": "outer::Base::run(int,...)",
  "function": {
    "function_name": "run",
    "qualified_name": "outer::Base::run",
    "scope": [
      {
        "name": "outer",
        "classification": "unknown",
        "evidence": "mangled_name"
      },
      {
        "name": "Base",
        "classification": "unknown",
        "evidence": "mangled_name"
      }
    ],
    "explicit_parameter_count": 1,
    "is_variadic": true,
    "implicit_this": "unknown",
    "return_type": { "status": "not_encoded" }
  },
  "c_declarator": {
    "identifier": "outer_Base_run_2e7dec0e",
    "text": "outer_Base_run_2e7dec0e(int param_1, ...)"
  }
}
```

The CLI emits compact JSON on one line. Examples in this document are formatted
for readability.

## Top-level fields

| Field | Presence | Meaning |
| --- | --- | --- |
| `schema_version` | Always | Version of this structured wrapper. Currently `19`. |
| `ast` | Always | Authoritative semantic Borland AST. It never contains `original_encoding`. |
| `rendered` | Always | Human-readable C++-style rendering derived from `ast`. |
| `function` | Functions only | Derived identity, scope evidence, and arity facts. |
| `c_declarator` | Functions only | Return-type-free, name-aware C declarator plus any lowering notes. |
| `ilink_map_rendered` | `--ilink-map` only | ilink32 MAP-file spelling of the symbol (see below). Absent otherwise, so schema version `19` is unchanged. |

Optional fields are omitted, not serialized as `null`.

`ast` is the source of truth. All other fields are derived views and do not
participate in semantic re-encoding.

### `ilink_map_rendered`

`borlandunmangler --json --ilink-map` adds this derived string: the symbol as
ilink32 and tlink32 spell it in MAP files. Their demangler skips the byte after
a length-prefixed type name that contains `@`, so a pointer, reference or
`unsigned` marker, or a lone `int`, directly after a qualified type is lost
(and `t<n>` repeats copy the loss); `T* const` reads `const T*`; a
constructor/destructor is named by the text after the last `::` of its class;
a leading global `::` is omitted. `rendered` stays the correct rendering.
Example:

```text
$ borlandunmangler --ilink-map '@Damage@apply$qqrp16Damage@Componentp15SSDamageContextfll'
Damage::apply(Damage::Component*,SSDamageContext,float,long,long) __fastcall
```

## Special AST states

### Raw exception helper identifiers

A top-level `raw_exception_helper_identifier` represents BCC32's non-C++
exception backend. Its shape is:

```json
{
  "schema_version": 19,
  "ast": {
    "kind": "raw_exception_helper_identifier",
    "tag": "ch",
    "serial": 0,
    "identifier": "pass16_exception_wrapper_probe",
    "provenance": "compiler_shape"
  },
  "rendered": "_$CHA$pass16_exception_wrapper_probe"
}
```

`tag` is one of `fl`, `ch`, `catch`, `dc`, `tl`, or `ect`. `serial` is a
32-bit unsigned value whose wire digits are least-significant-first base 26.
`identifier` is the raw identifier appended by the non-C++ producer branch.
Byte parsing records `compiler_shape`; producer-side integrations may assert
`bcc32_exception_backend`.

### Named type identity

Known named identity serializes `type_node_key`, `compiler_kind`, and the
optional `template_declaration_key`. Equal `type_node_key` values model the
initial exact-node comparison. Distinct kind-`0x17` nodes can compare equal
only when both have the same `template_declaration_key` and equivalent
structured template bindings. Ordinary names and kind `0x18` must omit the
template declaration field. Parsed bytes retain
`{"kind":"unknown_from_mangled_bytes"}`.

### Wide-integral values

The `$j` wide-integral value state is explicit. BCC32 helper
`mangleAppendUnsigned64Decimal` (`0x004711d8`) destructively replaces its raw
value with each remainder and stops as soon as that remainder is zero. It thus
drops trailing decimal zeroes: raw values `1`, `10`, and `100` all emit `1`,
`120` emits `12`, and zero emits no digits.

A producer-known value retains the exact raw compiler field:

```json
{
  "kind": "wide_integral",
  "ty": { "kind": "primitive", "primitive": "int64" },
  "value": { "kind": "producer_known_raw", "raw_value": 120 }
}
```

Parsing the resulting bytes cannot reconstruct the lost zeroes, so it uses an
explicit non-inventing state for a nonempty spelling:

```json
{
  "kind": "wide_integral",
  "ty": { "kind": "primitive", "primitive": "int64" },
  "value": { "kind": "emitted_unknown_raw", "digits": "12" }
}
```

An empty emitted field uniquely proves raw value zero, so the parser represents
it as `producer_known_raw` with `raw_value: 0`. Nonempty parsed digits use
`emitted_unknown_raw`; they are canonical unsigned decimal and cannot end in
`0`. Both states semantically encode without retaining or consulting original
input bytes; JSON round trips preserve the selected state exactly.

### Template-static helper wrappers

`template_static_data_helper` is a complete structured prefix wrapper. Cleaned
BCC32 5.2 callers of `createExceptionHelperIdentifier`
(`0x00443b7c`) pass `g_currentFunctionSymbol` through
`mangleEncodeTemplateStaticHelper` (`0x004721e8`), which prefixes the complete
ordinary `mangleEncodeSymbol` result. The helper therefore retains exactly one
wrapped ordinary `data` or `function` entity:

```json
{
  "kind": "template_static_data_helper",
  "flavor": { "kind": "exception", "tag": "tl", "serial": 0 },
  "wrapped": {
    "kind": "function",
    "parameters": [
      { "kind": "primitive", "primitive": "int" }
    ],
    "variadic": false,
    "calling_convention": "cdecl",
    "qualifiers": { "is_const": false, "is_volatile": false },
    "save_registers": false
  }
}
```

Encoding emits the closed `cf` or exception tag/serial prefix followed by the
full wrapped ordinary symbol, including a function signature. Parsing those
prefixed bytes recovers the wrapper and its wrapped entity. Rendering, function
metadata, and C declarators treat a wrapped function as a function. Nested
wrappers and special/helper entities are rejected.

### Empty-prefix wrappers

The producer-known `empty_prefix_wrapper` symbol entity represents cleaned
BCC32 5.2 code at `0x00408057` passing an empty prefix to
`mangleEncodeTemplateStaticHelper` (`0x004721e8`), producing one `@` followed by
an ordinary data or function encoding. The wrapped entity therefore retains the
ordinary signature when the input symbol is a function:

```json
{
  "kind": "empty_prefix_wrapper",
  "wrapped": {
    "kind": "function",
    "parameters": [],
    "variadic": false,
    "calling_convention": "cdecl",
    "qualifiers": { "is_const": false, "is_volatile": false },
    "save_registers": false
  }
}
```

Only an ordinary `data` or `function` entity may be wrapped, and wrappers cannot
nest. The bytes are ambiguous with a direct symbol whose first scope component
is empty (`@@...`), so the byte-only parser conservatively returns that direct
scope interpretation. The wrapper variant is used only when compiler/backend
producer provenance is independently known.

## Function metadata

`function.function_name` is the unqualified function spelling. Constructors,
destructors, conversions, operators, and template scopes retain their rendered
semantic names.

`function.qualified_name` joins the rendered scope and function name with `::`.

`function.name_discriminator`, when present, exposes the decimal compiler
discriminator attached to the function name. `function.local_scope_discriminators`
lists discriminators on structural local-class scopes. Both also appear in the
derived identity spelling as `[borland#N]`, preventing ABI-distinct names from
collapsing to one displayed identity.

`function.explicit_parameter_count` counts fixed parameters explicitly present
in the mangled signature. It does not count:

- the variadic `...` marker;
- a possible implicit member-function `this` argument;
- hidden ABI parameters such as return-object storage.

`function.is_variadic` separately reports whether the signature ends in `...`.

`function.implicit_this` has three possible values:

| Value | Meaning |
| --- | --- |
| `present` | The mangled form proves a non-static member context. |
| `absent` | An unscoped global function proves no member `this`. |
| `unknown` | A scope exists, but mangling alone cannot distinguish a namespace function from an ordinary unqualified member function. |

`function.return_type` is always:

```json
{ "status": "not_encoded" }
```

Ordinary top-level Borland function mangling omits the return type. The tool
does not silently substitute `void`. Nested `Type::Function` AST nodes do carry
a mandatory return type because BCC32's recursive type production always emits
`$<return-type>`.

Top-level `FunctionSignature` has no `return_type` field. Nested function return
types are mandatory. The semantic `unknown` variant represents
BCC32's provenance-neutral `?`; `anonymous_or_empty` represents token `0`;
`closure` contains a `near` or `far` flavor and a nested `ty`.

Identities that participate in the grammar are structural:

- `local_scope` contains `function_scope`, `function_name`, and
  `function_signature` rather than a flat enclosing-function string;
- global/member-address template arguments contain boxed identifier components;
  these admit ordinary, compiler-generated, template, and explicit empty
  identifier-emitter forms while rejecting namespace/local placeholders;
- `global_namespace` represents a compiler-emitted empty scope without abusing
  an empty source identifier;
- `compiler_generated_identifier` separates BCC32 extension spellings such as
  `_$A` from ordinary C++ source identifiers.

Derived function summaries preserve compiler discriminators and include
`local_type_encoding` scope evidence. Virtual thunks use semantic
`calling_convention`, `owner_adjustment`, `symbol_adjustment`, and
`parameter_adjustment` fields.

Additional semantic distinctions are represented as follows:

- `frontend_truncated` is an explicit irreversible 251-byte transport category
  constructed only by `preserve_bcc32_frontend_truncated` after a caller has
  independently established compiler/build provenance; it is never inferred
  from a parser failure or consulted by semantic encoding;
- `anonymous_or_empty` is the provenance-neutral type for token `0`, and
  primitive `bool` canonically represents `4bool`;
- `parameter_qualified` separates parameter-node CV flags from the raw type used
  by BCC32's repeated-parameter table;
- `empty_identifier` and scope-level `compiler_generated_identifier` represent
  the complete identifier-emitter domain used by template address arguments;
- `template_static_data_helper` contains a structured `flavor`: `cf`, or an
  exception tag/serial pair. No opaque prefix string is accepted.

Compiler-only terminal and provenance distinctions are represented as follows:

- `anonymous_compiler_slot.index` is nullable: a decimal value represents the
  RTTI-enabled form, while `null` represents the live `-RT-` empty slot;
- terminal primitive variant `internal_ur` represents compiler kind `0x12`;
- `compiler_shortened.provenance` distinguishes a digest-shaped parse from a
  spelling extracted directly from a BCC32 object;
- `frontend_truncated.provenance` is always `bcc32_object`. Ordinary `parse()`
  and `parse_bcc32_object_symbol()` never infer truncation from length, prefix,
  or parse failure. Callers with independent build/compiler evidence explicitly
  use `preserve_bcc32_frontend_truncated()`.

The provenance-neutral `unscoped_at_identifier` variant represents a bare
`@identifier`. It preserves the byte-level ambiguity between an unscoped C++
data name and legacy C/linker decoration without claiming either producer.
`anonymous_compiler_slot.provenance` marks terminal numeric names as
`numeric_or_compiler_generated`, while empty slots and `$vsn`/`$vsf` suffixes
are `compiler_generated`. Parameter vectors also retain structured spelling
provenance: `explicit_parameter` marks a fully emitted type whose bytes may hide
distinct compiler nodes, while `parameter_back_reference` stores a validated
`t1..tz` index plus its resolved semantic `ty`. Neither variant stores raw text.

The cleaned-BCC32 type grammar includes these structures:

- pointer/reference nodes carry `indirection_family` (`kind11`, `kind13`, or
  `kind14`), producing `p/r`, `n/m`, or `up/um`; `um` is recursive;
- `local_named` separates a local type's length-prefixed identifier from its
  external discriminator and enclosing-function identity postfix;
- `unsupported_compiler_value` represents the internal template-value default
  branch. Parsed bare separators have `compiler_kind: null`; constructed nodes
  may retain a non-body-producing compiler kind. No raw spelling is stored.
- `legacy_linker_name` structurally records identifier, prefix/case policy,
  optional parameter-node slot count, and explicit BCC32 compiler-context
  provenance. `address_derived_linker_label` and
  `current_function_serial_linker_name` cover the two non-C++ compiler metadata
  builders. Ordinary `parse()` never infers these producers from ambiguous
  bytes; it retains `undecorated` or `unscoped_at_identifier` instead.

Every `named` type contains `provenance`. A parsed
single-component unqualified spelling uses
`ordinary_or_undiscriminated_local`, because BCC32 emits identical bytes for
an ordinary global type and a local class whose compiler node has no
discriminator. Qualified or explicitly constructed ordinary types use
`ordinary`; the parser never invents a local function scope absent from bytes.

Template values carry non-emitted compiler equality identity. `global_address`
carries `identity`, either
`unknown_from_mangled_bytes` or a known qualified target plus the second
compiler payload discriminator. `member_address` similarly carries an unknown
or known qualified-member identity. Bodyless `unsupported_compiler_value`
arguments carry unknown identity or the two known words for internal kind 8.
These fields influence canonical parameter back-reference selection but never
emit bytes. Parsed unknown identities are deliberately not assumed equal;
explicit `parameter_back_reference` nodes retain equality proven by input
syntax without inventing hidden values.

Recursive member-pointer and closure types use the same conservative identity
rule. `member_pointer.identity` is either
`unknown_from_mangled_bytes` or a producer-known declaration key.
`closure.identity` is either unknown or the producer-known metadata word and
byte compared by BCC32 before its nested function-shape comparison. These
fields never emit bytes. Matching parsed spellings are not assumed equal;
producer-known matching identities allow recursive signed-alias and
parameter-node-CV equivalence to select canonical `tN` references.

The known/unknown compiler type-equality state recovered from
`compilerTypesEquivalent` at `0x0043dbc8` and
`compilerFunctionShapesEquivalent` at `0x0043e340` includes:

- pointer/reference `equality_identity` retains producer-known qualifier bits
  outside emitted mask `0x83`; parsed pointer bytes use unknown identity;
- nested function `equality_identity` retains only non-emitted comparison bits.
  Ordinary type equality applies the hidden portion `0x7349` of compiler mask
  `0x7f4d`, while closure shape equality applies hidden mask `0xf349` from
  `0xff4d`;
- named types carry producer-known exact node/template declaration identity or
  parsed-unknown identity. Matching emitted components alone do not prove
  compiler pointer equality;
- `known_anonymous_or_empty` distinguishes producer-known kind `0x17` from
  kind `0x18` and retains the compiler-node key despite both emitting `0`;
- `internal_identity_value` models kind `0x1c` identity and the compiler's
  equality-disable state. It is explicitly unencodable because no producer
  token for that internal kind has been recovered.

None of these identity fields emit bytes. Unknown parsed values never infer a
back-reference, and no input spelling or `original_encoding` fallback is used.

Producer-known recursive identity graphs represent bodyless
`unsupported_compiler_value` arguments. `known_recursive_graph` stores an
arena `root` and `nodes`; each node carries `compiler_kind` plus exactly one of
`kind0`, `pair_words`, `single_word`, `recursive`, or `never_equivalent`
payloads. Recursive `next` and `child` fields are nullable arena indices. The
semantic encoder validates exact kind/payload correspondence, index bounds,
root/top-kind agreement, reachability, and acyclicity. Its iterative comparison
matches BCC32's table-marked kinds 10..19, 31..35, 41..42, and 50..53,
including the compiler's unusual rule that two null children are accepted but
two null next links are unequal. Parsed bare `$` arguments remain
`unknown_from_mangled_bytes`; the graph influences `tN` selection but emits no
bytes. Kind-8 values use the `known_words` form.

Five BCC32 internal-equality distinctions are used when selecting canonical
`tN` references:

- nested function identity records the producer policy that permits a
  prototype/no-prototype mismatch; when both prototype bits are set, BCC32
  deliberately skips the parameter comparison;
- member-pointer identity retains the complete qualifier byte in addition to
  the owner declaration key;
- closure identity records whether the producer skipped its metadata-only
  leading parameter before comparing the visible function shape;
- named identity distinguishes compiler kind `0x17` from related kind `0x18`,
  so producer keys of different kinds never collapse;
- internal kind `0x1c` identity has an optional producer key, preserving
  BCC32's initial same-node fast path even when value comparison is disabled.

These fields are producer-only evidence. Parsed mangled bytes retain unknown
identity, and none of these fields emits bytes or permits an
`original_encoding` fallback.

A terminal template-sentinel name is structural. Its `name` contains the same
template grammar used by scope components:

```json
{
  "kind": "template",
  "name": "T",
  "arguments": [
    { "kind": "type", "value": { "kind": "primitive", "primitive": "int" } }
  ]
}
```

For example, `@%T$ti%` parses to this name and semantically re-encodes to the
same bytes after an AST-to-JSON-to-AST round trip. The delimiter-bearing raw
spelling is never retained as an encoder fallback.

Producer-known identity objects serialize in these shapes (the
surrounding type node determines the field name):

```json
{
  "named_identity": {
    "kind": "known",
    "type_node_key": 17,
    "template_declaration_key": 23,
    "compiler_kind": "named17"
  },
  "function_equality_identity": {
    "kind": "known",
    "non_emitted_comparison_bits": 8,
    "prototype_mismatch_allowed": true
  },
  "member_pointer_identity": {
    "kind": "known",
    "producer_key": 23,
    "qualifier_bits": 129
  },
  "closure_identity": {
    "kind": "known",
    "metadata_word": 3,
    "metadata_byte": 1,
    "has_ignored_leading_parameter": true
  },
  "internal_identity_value": {
    "kind": "internal_identity_value",
    "identity_value": 4660,
    "comparison_enabled": false,
    "producer_key": 29
  }
}
```

`named_identity.compiler_kind` is `named17` or `related18`. The corresponding
unknown identity remains `{ "kind": "unknown_from_mangled_bytes" }`.

For example, an operator-local class scope is represented as:

```json
{
  "kind": "local_scope",
  "discriminator": "0",
  "function_scope": [{ "kind": "identifier", "name": "Callable" }],
  "function_name": { "kind": "operator", "operator": "function_call" },
  "function_signature": {
    "parameters": [],
    "variadic": false,
    "calling_convention": "cdecl",
    "qualifiers": { "is_const": false, "is_volatile": false },
    "save_registers": false
  },
  "class_name": "Local"
}
```

Semantic encoding validates identifiers, discriminators, array bounds,
signedness combinations, template integer domains, address shapes, variadic
sentinels, and context-sensitive Pascal conventions. Decoder-compatible input
outside BCC32's canonical producer domain may parse but fail semantic encoding
or encode to its canonical spelling. There is no `original_encoding` fallback.

## Scope classification and evidence

Each derived function-scope entry has `name`, `classification`, and `evidence`.
The classifications are:

- `unknown`
- `class`

The evidence values are:

- `mangled_name`
- `constructor_encoding`
- `destructor_encoding`
- `member_cv_qualifiers`
- `local_type_encoding`

An ordinary scope component remains `unknown`; its text alone does not say
whether it is a class or namespace. The final scope is classified as `class`
only when constructor/destructor syntax or member CV qualifiers prove it.
Structural `local_scope` components are classes by construction and use
`local_type_encoding`; this does not by itself prove whether an ordinary method
has an implicit `this` parameter.

For example, this controlled template constructor:

```text
@outer@%Box$tc$ii$3%@$bctr$qv
```

has the following derived summary:

```json
{
  "function_name": "Box<char,3>",
  "qualified_name": "outer::Box<char,3>::Box<char,3>",
  "scope": [
    {
      "name": "outer",
      "classification": "unknown",
      "evidence": "mangled_name"
    },
    {
      "name": "Box<char,3>",
      "classification": "class",
      "evidence": "constructor_encoding"
    }
  ],
  "explicit_parameter_count": 0,
  "is_variadic": false,
  "implicit_this": "present",
  "return_type": { "status": "not_encoded" }
}
```

## C declarators and lowering notes

`c_declarator.identifier` is a valid flattened C identifier. Its eight-hex-digit
suffix is derived from the semantic mangled spelling and prevents collisions
between constructors, destructors, operators, templates, and qualified names
that otherwise flatten identically.

`c_declarator.text` contains a recursive, name-aware declarator with synthetic
parameter names `param_1`, `param_2`, and so on. It deliberately omits the
unknown top-level return type. Pointer, array, and function precedence is
preserved, for example:

```c
outer_takes_function_b3b367c5(
    int (*param_1)(double param_1),
    void *param_2
)
```

When a C++ or Borland-only construct has no direct portable-C representation,
the optional `lowerings` array records every conversion. Possible notes cover:

- C++ references lowered to pointers;
- member pointers or named C++ types lowered to `void *`; behind a pointer or
  reference a named type is `void` with its own qualifiers, so `const T *` and
  `const T &` both read `const void *` and `T *const` reads `void * const`;
- Borland memory models or pointer categories lowered to ordinary pointers;
- Borland calling conventions and `__saveregs` omitted;
- a synthetic named anchor needed for a parameterless C++ variadic function;
- a nested function return type that was not encoded and had to be lowered.

`lowerings` is omitted when it would be empty.

## Non-function symbols

Ordinary data, descriptors, thunks, non-function compiler helpers, undecorated
names, and compiler-shortened names have no function or C-declarator fields.
For example:

```json
{
  "schema_version": 19,
  "ast": {
    "kind": "decorated",
    "legacy_uppercase": false,
    "scope": [
      { "kind": "identifier", "name": "outer" }
    ],
    "name": { "kind": "identifier", "name": "data" },
    "entity": { "kind": "data" }
  },
  "rendered": "outer::data"
}
```

## Multiple inputs and errors

With multiple command-line symbols or standard-input lines, the CLI emits
newline-delimited JSON: one complete object per successfully parsed symbol.
Diagnostics go to standard error. The process returns failure if any input
cannot be parsed or requested output cannot be generated.

## Bare-AST output mode

`--ast-json` emits only the semantic AST and omits the versioned wrapper and all
derived fields:

```text
borlandunmangler --ast-json '@outer@Base@run$qie'
```

```json
{
  "kind": "decorated",
  "legacy_uppercase": false,
  "scope": [
    { "kind": "identifier", "name": "outer" },
    { "kind": "identifier", "name": "Base" }
  ],
  "name": { "kind": "identifier", "name": "run" },
  "entity": {
    "kind": "function",
    "parameters": [
      { "kind": "primitive", "primitive": "int" }
    ],
    "variadic": true,
    "calling_convention": "cdecl",
    "qualifiers": {
      "is_const": false,
      "is_volatile": false
    },
    "save_registers": false
  }
}
```

`--json` and `--ast-json` are mutually exclusive. Use `--json` for the
versioned, derived wrapper and `--ast-json` when only the unversioned semantic
AST is needed.
