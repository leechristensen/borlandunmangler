# BCC32 5.2 OMF symbol emission

The Rust extractor follows the TIS *Relocatable Object Module Format*, Portable
Formats Specification 1.1 record layouts. `tests/omf_records.rs` constructs
records independently and verifies every name-bearing layout, library paging,
and BCC32's permitted non-balancing checksum bytes.

## Record selection observed from BCC32

The controlled `bcc_omf_selection_probe.cpp` object establishes:

| Source/linker role | Record | Controlled names |
|---|---:|---|
| referenced external | `EXTDEF` (`8c`) | `_external_data`, `@external_function$qi` |
| externally visible definition | `PUBDEF` (`90`) | `_public_uninitialized`, `_public_initialized`, `@public_function$qi` |
| module-local definition | no externally linkable name in this BCC32 object | static data/function storage is addressed within its segment |
| mergeable compiler data | `COMDEF` (`b0`) | RTTI, vtables, template static data/functions, local-class descriptors |
| local public definitions in the Tribes corpus | `LPUBDEF` (`b6`/`b7`) | 1,293 16-bit-offset and 15 32-bit-offset occurrences |

The full checked-in corpus contains symbol sources of types `88`, `8c`, `90`,
`91`, `b0`, `b6`, and `b7`, and its inventory has zero failed inputs. BCC32 5.2 uses
communal definitions—not `COMDAT`—for the controlled link-once template/RTTI
cases. No `C2`/`C3` record occurs in the supplied corpus.

The extractor nevertheless implements all TIS name-bearing definitions and
references: IMPDEF/EXPDEF (`88/A0`), EXTDEF/LEXTDEF, PUBDEF/LPUBDEF,
COMDEF/LCOMDEF, CEXTDEF, COMDAT, LINSYM/NBKPAT logical-name references, ALIAS,
and the shared LNAMES/LLNAMES index stream. WKEXT and FIXUPP carry indices to
names already defined by those records and therefore introduce no new spelling.

The historical TDUMP inclusion audit is recorded in
`evidence/tdump-inclusion-audit.json`. Across the 969 hash-unique inputs in that
snapshot, TDUMP listed 89,137 unique decorated names, all of which occurred in
the 89,159-name direct corpus. The direct reader found 22 additional names.
TDUMP is used only to prove set inclusion here, never to define parsing or
encoding behavior.

## Name limits and case

OMF count-prefixed names have a one-byte length and therefore a 255-byte hard
limit. Both top-level descriptor entry `0x00472228` and helper entry
`0x004721e8` call `0x0047206c` with EAX=`0xff`; ordinary top-level symbol paths
reach the same routine. `-iN` changes the frontend's maximum source-identifier
length but does not change this OMF output limit.

OMF stores symbol bytes without case normalization. TIS specifies external
resolution as a case-sensitive name match. TLINK32 exposes `-c` for its
case-sensitive link policy; changing linker policy does not alter bytes emitted
by BCC32. BCC32's Pascal convention uppercases before OMF emission, while C/C++
spellings preserve their convention-specific case.

OMF COMDAT selection is encoded by the high nibble of its Attributes byte
(no-match, pick-any, same-size, exact-match), with allocation in the low
nibble. The TIS OMF format has no COFF-style associative-COMDAT selection kind.
The extractor reads the public-name index independently of selection criteria;
selection affects linker retention, not mangling.
