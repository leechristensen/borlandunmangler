// Applies evidence-backed names and types to the BCC32 5.2 mangling cluster.
// @category BorlandUnmangler

import java.util.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

public class RecoverBcc32Mangler extends GhidraScript {
    private DataTypeManager dtm;
    private DataType voidType, byteType, boolType, intType, uintType, charPtr, emitByteCallbackPtr;
    private Structure typeNode, pointerType, arrayType, functionType, namedType, memberPointerType,
        symbolNode, functionSymbol, linkerSymbol, identifierRecord, parameterNode, scopeNode, scopeLink,
        ownerRecord, enclosingDeclaration, enclosingType, symbolLink, operatorRecord,
        templateInstance, templateDeclaration, templateBinding, templateFormal, templateValue,
        thunkRecord, thunkAdjustmentRecord, thunkAdjustmentTable, ownerParentLink,
        parameterMetadata, backendIdentityRecord, virtualTableWorkItem;

    private DataType pointer(DataType t) { return new PointerDataType(t, 4, dtm); }

    private Structure structure(String name, int size) throws Exception {
        CategoryPath path = new CategoryPath("/BCC32/Mangler");
        DataType old = dtm.getDataType(path, name);
        if (old != null) dtm.remove(old, TaskMonitor.DUMMY);
        StructureDataType s = new StructureDataType(path, name, size, dtm);
        return (Structure)dtm.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER);
    }

    private void field(Structure s, int offset, DataType t, String name, String comment) throws Exception {
        s.replaceAtOffset(offset, t, t.getLength(), name, comment);
    }

    private void buildTypes() throws Exception {
        dtm = currentProgram.getDataTypeManager();
        voidType = VoidDataType.dataType;
        byteType = ByteDataType.dataType;
        boolType = BooleanDataType.dataType;
        intType = IntegerDataType.dataType;
        uintType = UnsignedIntegerDataType.dataType;
        charPtr = pointer(CharDataType.dataType);
        FunctionDefinitionDataType emitByteCallback = new FunctionDefinitionDataType(
            new CategoryPath("/BCC32/Mangler"), "BccEmitByteCallback", dtm);
        emitByteCallback.setReturnType(voidType);
        emitByteCallback.setArguments(new ParameterDefinition[] {
            new ParameterDefinitionImpl("ch", uintType, "Low byte emitted to the selected object/text sink.")
        });
        DataType persistedEmitByteCallback = dtm.addDataType(
            emitByteCallback, DataTypeConflictHandler.REPLACE_HANDLER);
        emitByteCallbackPtr = pointer(persistedEmitByteCallback);

        typeNode = structure("BccTypeNode", 0x48);
        pointerType = structure("BccPointerType", 0x18);
        arrayType = structure("BccArrayType", 0x18);
        functionType = structure("BccFunctionType", 0x18);
        namedType = structure("BccNamedType", 0x48);
        memberPointerType = structure("BccMemberPointerType", 0x1c);
        identifierRecord = structure("BccIdentifierRecord", 0x0f);
        parameterNode = structure("BccParameterNode", 0x10);
        parameterMetadata = structure("BccParameterMetadata", 0x0d);
        backendIdentityRecord = structure("BccBackendIdentityRecord", 0x0c);
        virtualTableWorkItem = structure("BccVirtualTableWorkItem", 0x18);
        symbolNode = structure("BccSymbolNode", 0x54);
        functionSymbol = structure("BccFunctionSymbol", 0x54);
        linkerSymbol = structure("BccLinkerSymbol", 0x54);
        scopeNode = structure("BccScopeNode", 0x20);
        scopeLink = structure("BccScopeLink", 0x14);
        ownerRecord = structure("BccOwnerRecord", 0x40);
        ownerParentLink = structure("BccOwnerParentLink", 0x08);
        enclosingDeclaration = structure("BccEnclosingDeclaration", 0x08);
        enclosingType = structure("BccEnclosingType", 0x14);
        symbolLink = structure("BccSymbolLink", 0x14);
        operatorRecord = structure("BccOperatorRecord", 0x10);
        templateInstance = structure("BccTemplateInstance", 0x14);
        templateDeclaration = structure("BccTemplateDeclaration", 0x38);
        templateBinding = structure("BccTemplateBinding", 0x10);
        templateFormal = structure("BccTemplateFormal", 0x1c);
        templateValue = structure("BccTemplateValue", 0x18);
        field(typeNode, 0x00, UnsignedShortDataType.dataType, "kind", "Type opcode; 0x11/13 pointer/reference, 0x15 array, 0x16 function, 0x17 named, 0x19 member pointer.");
        field(typeNode, 0x04, uintType, "identity_value", "Opaque identity/value payload compared for type opcode 0x1c when compiler state permits structural comparison.");
        field(typeNode, 0x08, byteType, "qualifiers", "CV and type-category flags interpreted by emitType.");
        field(typeNode, 0x09, byteType, "function_flags", "Function CV/return-emission flags.");
        field(typeNode, 0x0a, byteType, "calling_convention", "BCC calling-convention discriminator.");
        field(typeNode, 0x0c, pointer(typeNode), "related_type", "Variant payload: pointee, return type, or declaration type.");
        field(typeNode, 0x10, PointerDataType.dataType, "variant_payload_10", "Variant payload: parameter list, array element, or named-type symbol.");
        field(typeNode, 0x14, pointer(identifierRecord), "identifier", "Named-type identifier record when this is a named type.");
        field(typeNode, 0x18, pointer(scopeLink), "scope", "Qualified-name scope chain.");
        field(typeNode, 0x32, byteType, "symbol_class", "Named-type symbol classification.");
        field(typeNode, 0x3c, PointerDataType.dataType, "owner_record", "Named/local type owner record.");
        field(typeNode, 0x2c, pointer(enclosingDeclaration), "enclosing_declaration", "Optional enclosing local declaration chain.");
        field(typeNode, 0x38, byteType, "linkage_flags", "Bit 0x40 forces a separator after the scope.");
        field(typeNode, 0x44, charPtr, "local_discriminator", "Optional compiler-generated local discriminator spelling.");
        field(typeNode, 0x40, pointer(templateInstance), "template_instance", "Instantiated-template metadata used by mangleEmitTemplateArguments.");

        field(identifierRecord, 0x0e, CharDataType.dataType, "spelling", "First byte of the flexible NUL-terminated identifier spelling.");
        field(parameterNode, 0x00, pointer(parameterNode), "next", "Next function parameter node.");
        field(parameterNode, 0x04, pointer(parameterMetadata), "metadata", "Optional backend parameter metadata used by thunk stack-adjustment calculation.");
        field(parameterNode, 0x08, pointer(typeNode), "type", "Declared parameter type.");
        field(parameterNode, 0x0e, byteType, "flags", "Bit 0x80 skips synthetic nodes; bits 0/1 are CV wrappers.");
        field(parameterMetadata, 0x0c, CharDataType.dataType, "classification", "Backend parameter classification; 0x81 marks the special tail parameter handled by thunk adjustment calculation.");
        field(backendIdentityRecord, 0x08, intType, "owner_key", "Backend owner key matched against thunk adjustment records.");
        field(virtualTableWorkItem, 0x00, pointer(virtualTableWorkItem), "next", "Next pending virtual-table entry.");
        field(virtualTableWorkItem, 0x04, pointer(functionSymbol), "source_function", "Source virtual function whose thunk/entry is emitted.");
        field(virtualTableWorkItem, 0x08, pointer(symbolNode), "generated_symbol", "Backend symbol receiving the selected virtual-table index.");
        field(virtualTableWorkItem, 0x0c, PointerDataType.dataType, "entry_context", "Context passed to the direct virtual-table entry emitter.");
        field(virtualTableWorkItem, 0x10, uintType, "direct_entry_flag", "Zero selects the normal thunk entry path; nonzero selects the alternate/direct path.");
        field(virtualTableWorkItem, 0x14, PointerDataType.dataType, "adjustment_context", "Non-null context selects the alternate parameter-adjustment entry path.");

        field(pointerType, 0x00, UnsignedShortDataType.dataType, "kind", "0x11/0x13 pointer-family opcode.");
        field(pointerType, 0x08, byteType, "qualifiers", "Pointer/reference kind and CV flags.");
        field(pointerType, 0x0c, pointer(typeNode), "target", "Referenced type.");
        field(arrayType, 0x00, UnsignedShortDataType.dataType, "kind", "0x15 array opcode.");
        field(arrayType, 0x0c, uintType, "bound", "Array bound emitted in decimal.");
        field(arrayType, 0x10, pointer(typeNode), "element_type", "Array element type.");
        field(functionType, 0x00, UnsignedShortDataType.dataType, "kind", "0x16 function opcode.");
        field(functionType, 0x08, byteType, "qualifiers", "Function flags including variadic bit 0x04.");
        field(functionType, 0x09, byteType, "return_and_cv_flags", "Return emission and function CV flags.");
        field(functionType, 0x0a, byteType, "calling_convention", "BCC calling-convention discriminator.");
        field(functionType, 0x0c, pointer(typeNode), "return_type", "Function return type.");
        field(functionType, 0x10, pointer(parameterNode), "parameters", "Function parameter-list head.");
        field(namedType, 0x00, UnsignedShortDataType.dataType, "kind", "0x17/0x18 named type opcode.");
        field(namedType, 0x09, byteType, "name_flags", "Qualified/template name selection flags.");
        field(namedType, 0x0c, pointer(typeNode), "related_type", "Optional related named type.");
        field(namedType, 0x10, pointer(symbolNode), "symbol", "Declaration symbol for qualified emission.");
        field(namedType, 0x14, pointer(identifierRecord), "identifier", "Type identifier record.");
        field(namedType, 0x18, pointer(scopeLink), "scope", "Qualified type scope.");
        field(namedType, 0x40, pointer(templateInstance), "template_instance", "Instantiated-template metadata.");
        field(namedType, 0x44, charPtr, "local_discriminator", "Optional local-type discriminator.");
        field(namedType, 0x32, byteType, "symbol_class", "Named-type symbol classification.");
        field(namedType, 0x3c, pointer(ownerRecord), "owner_record", "Owner record used for qualified local names.");
        field(memberPointerType, 0x00, UnsignedShortDataType.dataType, "kind", "0x19 member-pointer opcode.");
        field(memberPointerType, 0x08, pointer(typeNode), "member_type", "Pointed-to member type.");
        field(memberPointerType, 0x0c, pointer(namedType), "owner_type", "Owning class type.");
        field(memberPointerType, 0x10, byteType, "qualifiers", "Member-pointer CV flags.");

        field(symbolNode, 0x0c, pointer(typeNode), "type", "Declared type used by top-level mangling.");
        field(symbolNode, 0x08, uintType, "flags", "Compiler symbol and descriptor flags.");
        field(symbolNode, 0x14, pointer(identifierRecord), "identifier_record", "Compiler identifier record.");
        field(symbolNode, 0x18, pointer(scopeLink), "scope", "Owning namespace/class/local scope.");
        field(symbolNode, 0x2c, intType, "backend_identity", "Backend identity key used for thunk adjustment lookup when C++ linker names are disabled.");
        field(symbolNode, 0x30, UnsignedShortDataType.dataType, "backend_index", "Backend-assigned symbol index updated when a generated thunk symbol is emitted.");
        field(symbolNode, 0x32, byteType, "symbol_class", "Compiler symbol classification used by linker-name selection.");
        field(symbolNode, 0x3c, pointer(ownerRecord), "owner_record", "Owner record; BccLinkerSymbol models the low-byte emission-mode variant.");
        field(symbolNode, 0x44, byteType, "function_kind", "Primary ordinary/operator/conversion/ctor/dtor selector.");
        field(symbolNode, 0x50, byteType, "alternate_function_kind", "Alternate selector used for nested/local function symbols.");
        field(functionSymbol, 0x08, uintType, "flags", "Function CV and compiler symbol flags.");
        field(functionSymbol, 0x0c, pointer(functionType), "type", "Function type.");
        field(functionSymbol, 0x14, pointer(operatorRecord), "operator_record", "Operator record for operator functions.");
        field(functionSymbol, 0x18, pointer(scopeLink), "scope", "Owning scope.");
        field(functionSymbol, 0x32, byteType, "symbol_class", "Compiler symbol classification.");
        field(functionSymbol, 0x3c, pointer(ownerRecord), "owner_record", "Owner record for nested/local functions.");
        field(functionSymbol, 0x44, byteType, "function_kind", "Primary function-name category.");
        field(functionSymbol, 0x50, byteType, "alternate_function_kind", "Alternate function-name category.");
        field(linkerSymbol, 0x08, uintType, "flags", "Compiler symbol flags.");
        field(linkerSymbol, 0x0c, pointer(typeNode), "type", "Declared symbol type.");
        field(linkerSymbol, 0x14, pointer(identifierRecord), "identifier_record", "Linker-visible identifier.");
        field(linkerSymbol, 0x18, pointer(scopeLink), "scope", "Owning scope.");
        field(linkerSymbol, 0x32, byteType, "symbol_class", "Compiler symbol classification.");
        field(linkerSymbol, 0x3c, byteType, "emission_mode", "Low-byte linker emission mode.");

        field(scopeLink, 0x10, pointer(scopeNode), "scope", "Resolved scope node.");
        field(scopeNode, 0x14, pointer(identifierRecord), "identifier", "Compiler identifier record.");
        field(scopeNode, 0x18, pointer(scopeLink), "parent_link", "Enclosing scope indirection.");
        field(ownerRecord, 0x00, UnsignedShortDataType.dataType, "kind", "Owner kind; 0x17 is required by the thunk adjustment lookup path.");
        field(ownerRecord, 0x10, pointer(symbolNode), "scope_symbol", "Scope symbol selected by the top-level mangler.");
        field(ownerRecord, 0x15, byteType, "lookup_flags", "Bit 0x40 requests backend owner-identity materialization before thunk lookup.");
        field(ownerRecord, 0x18, pointer(ownerParentLink), "parent_link", "Link followed by the thunk adjustment-record resolver when this owner has no direct record.");
        field(ownerRecord, 0x2c, pointer(backendIdentityRecord), "backend_identity_record", "Backend identity record whose +0x08 key is matched against thunk adjustment records.");
        field(ownerRecord, 0x38, byteType, "backend_flags_low", "Low byte of the backend owner-flag word used while constructing virtual-thunk metadata.");
        field(ownerRecord, 0x39, byteType, "flags", "Bit 0x10 requests the local separator discriminator.");
        field(ownerRecord, 0x3c, pointer(symbolNode), "distinguished_symbol", "Symbol compared when selecting the local separator.");
        field(ownerParentLink, 0x04, pointer(ownerRecord), "parent_owner", "Next owner searched for a thunk adjustment record.");
        field(enclosingDeclaration, 0x04, pointer(enclosingType), "type", "Enclosing declaration type record.");
        field(enclosingType, 0x00, UnsignedShortDataType.dataType, "kind", "Kind 1 identifies a recursively emitted enclosing symbol.");
        field(enclosingType, 0x10, pointer(symbolLink), "symbol_link", "Link to the enclosing symbol.");
        field(symbolLink, 0x10, pointer(symbolNode), "symbol", "Resolved compiler symbol.");

        field(operatorRecord, 0x0c, byteType, "opcode", "Compiler operator discriminator mapped to a Borland token.");

        field(templateInstance, 0x0c, pointer(templateDeclaration), "declaration", "Template declaration and formal-parameter metadata.");
        field(templateInstance, 0x10, pointer(templateBinding), "bindings", "Actual template arguments.");
        field(templateDeclaration, 0x34, pointer(templateFormal), "formals", "Formal template parameters parallel to bindings.");
        field(templateDeclaration, 0x14, pointer(identifierRecord), "identifier", "Template identifier record.");
        field(templateBinding, 0x00, pointer(templateBinding), "next", "Next actual template argument.");
        field(templateBinding, 0x04, uintType, "is_non_type", "Zero selects $t; nonzero selects the value-record production.");
        field(templateBinding, 0x08, pointer(templateValue), "type_or_value", "BccTypeNode for $t (cast by that branch), otherwise BccTemplateValue.");
        field(templateBinding, 0x0c, uintType, "qualifiers", "CV qualifiers applied to a $t argument.");
        field(templateFormal, 0x00, pointer(templateFormal), "next", "Next formal template parameter.");
        field(templateFormal, 0x18, pointer(typeNode), "declared_type", "Declared type for non-type template argument encoding.");
        field(templateValue, 0x00, UnsignedShortDataType.dataType, "kind", "1=$g, 2=$i, 3=$j, 5=$m.");
        field(templateValue, 0x10, pointer(templateValue), "payload_low_or_next", "Overlay: scalar low 32 bits or next recursive value node.");
        field(templateValue, 0x14, pointer(templateValue), "payload_high_or_child", "Overlay: scalar high 32 bits or child recursive value node.");

        thunkRecord = structure("BccVirtualThunkRecord", 0x18);
        thunkAdjustmentRecord = structure("BccThunkAdjustmentRecord", 0x3a);
        thunkAdjustmentTable = structure("BccThunkAdjustmentTable", 0x08);
        field(thunkAdjustmentRecord, 0x00, pointer(thunkAdjustmentRecord), "next", "Next record in the backend thunk-adjustment list.");
        field(thunkAdjustmentRecord, 0x04, intType, "owner_key", "Backend owner identity key.");
        field(thunkAdjustmentRecord, 0x2c, intType, "adjustment", "Backend adjustment copied into BccVirtualThunkRecord.adjustment_08.");
        field(thunkAdjustmentRecord, 0x32, byteType, "record_kind", "Record discriminator; 0x0e selects the record directly.");
        field(thunkAdjustmentRecord, 0x39, byteType, "record_flags", "Bit 0x04 requests alternate thunk-adjustment record resolution.");
        field(thunkAdjustmentTable, 0x04, pointer(thunkAdjustmentRecord), "head", "Head of the thunk-adjustment record list.");
        field(thunkRecord, 0x00, pointer(thunkRecord), "next", "Intrusive list link.");
        field(thunkRecord, 0x04, pointer(symbolNode), "symbol", "Symbol used to locate this thunk record.");
        field(thunkRecord, 0x08, intType, "adjustment_08", "First signed hexadecimal adjustment.");
        field(thunkRecord, 0x0c, intType, "adjustment_0c", "Second signed hexadecimal adjustment.");
        field(thunkRecord, 0x10, intType, "adjustment_10", "Third signed hexadecimal adjustment.");
        field(thunkRecord, 0x14, byteType, "dispatch_kind", "Emitted as A + value.");
        field(thunkRecord, 0x15, byteType, "format_version", "Emitted as 1 + value.");
    }

    private Parameter regParam(String name, DataType type, String registerName) throws Exception {
        Register r = currentProgram.getRegister(registerName);
        if (r == null) throw new IllegalStateException("missing register " + registerName);
        return new ParameterImpl(name, type, r, currentProgram);
    }

    private Parameter stackParam(String name, DataType type, int stackOffset) throws Exception {
        return new ParameterImpl(name, type, stackOffset, currentProgram);
    }

    private void prototype(long address, String name, DataType ret, String proof, Parameter... params) throws Exception {
        Function f = getFunctionAt(toAddr(address));
        if (f == null) throw new IllegalStateException("missing function at " + Long.toHexString(address));
        f.setName(name, SourceType.USER_DEFINED);
        f.setComment(proof);
        ReturnParameterImpl returnValue;
        if (ret instanceof VoidDataType) {
            returnValue = new ReturnParameterImpl(ret, currentProgram);
        } else if (ret.getLength() <= 4) {
            returnValue = new ReturnParameterImpl(ret, currentProgram.getRegister("EAX"), currentProgram);
        } else if (ret.getLength() == 8) {
            VariableStorage storage = new VariableStorage(currentProgram,
                currentProgram.getRegister("EDX"), currentProgram.getRegister("EAX"));
            returnValue = new ReturnParameterImpl(ret, storage, currentProgram);
        } else {
            returnValue = new ReturnParameterImpl(ret, currentProgram);
        }
        f.updateFunction(null, returnValue, Arrays.asList(params), Function.FunctionUpdateType.CUSTOM_STORAGE,
            true, SourceType.USER_DEFINED);
    }

    private void standardPrototype(long address, String name, String convention, DataType ret,
            String proof, Parameter... params) throws Exception {
        Function f = getFunctionAt(toAddr(address));
        if (f == null) throw new IllegalStateException("missing function at " + Long.toHexString(address));
        f.setName(name, SourceType.USER_DEFINED);
        f.setComment(proof);
        ReturnParameterImpl returnValue = new ReturnParameterImpl(ret, currentProgram);
        f.updateFunction(convention, returnValue, Arrays.asList(params),
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
    }

    private Parameter dynamicParam(String name, DataType type) throws Exception {
        return new ParameterImpl(name, type, currentProgram);
    }

    private void label(long address, String name, DataType type) throws Exception {
        createLabel(toAddr(address), name, true);
        if (type != null) {
            Data existing = getDataAt(toAddr(address));
            if (existing != null && existing.getDataType().isEquivalent(type)) return;
            clearListing(toAddr(address), toAddr(address + type.getLength() - 1));
            createData(toAddr(address), type);
        }
    }

    private void labelOnly(long address, String name) throws Exception {
        createLabel(toAddr(address), name, true);
    }

    private void renameDecompilerLocals(long address, String... oldAndNew) throws Exception {
        Function f = getFunctionAt(toAddr(address));
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
        if (!result.decompileCompleted()) throw new IllegalStateException("decompile failed at " + f.getEntryPoint());
        Map<String,String> names = new HashMap<>();
        for (int i = 0; i < oldAndNew.length; i += 2) names.put(oldAndNew[i], oldAndNew[i + 1]);
        Iterator<HighSymbol> symbols = result.getHighFunction().getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            String replacement = names.get(symbol.getName());
            if (replacement == null || symbol.isParameter()) continue;
            try {
                HighFunctionDBUtil.updateDBVariable(symbol, replacement, symbol.getDataType(), SourceType.USER_DEFINED);
                println("renamed " + f.getName() + ": " + symbol.getName() + " -> " + replacement);
            } catch (Exception e) {
                println("unable to persist " + f.getName() + ":" + symbol.getName() + ": " + e.getMessage());
            }
        }
        decompiler.dispose();
    }

    private void retypeDecompilerLocal(long address, String name, DataType type) throws Exception {
        Function f = getFunctionAt(toAddr(address));
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        DecompileResults result = decompiler.decompileFunction(f, 60, monitor);
        if (!result.decompileCompleted()) throw new IllegalStateException("decompile failed at " + f.getEntryPoint());
        Iterator<HighSymbol> symbols = result.getHighFunction().getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            if (symbol.getName().equals(name) && !symbol.isParameter()) {
                HighFunctionDBUtil.updateDBVariable(symbol, name, type, SourceType.USER_DEFINED);
                println("retyped " + f.getName() + ": " + name + " as " + type.getDisplayName());
                break;
            }
        }
        decompiler.dispose();
    }

    private void applyThunkStackRecord() throws Exception {
        Function f = getFunctionAt(toAddr(0x00471f08L));
        StackFrame frame = f.getStackFrame();
        for (int offset : new int[] {-0x20, -0x18, -0x14, -0x10, -0x0c, -0x0b}) {
            Variable variable = frame.getVariableContaining(offset);
            if (variable != null) frame.clearVariable(variable.getStackOffset());
        }
        frame.createVariable("thunk", -0x20, thunkRecord, SourceType.USER_DEFINED);
    }

    private void applyLinkerStackBuffers() throws Exception {
        DataType truncatedName = new ArrayDataType(CharDataType.dataType, 256, 1);
        for (long address : new long[] {0x0044ee20L, 0x0044f460L}) {
            Function f = getFunctionAt(toAddr(address));
            StackFrame frame = f.getStackFrame();
            for (Variable variable : frame.getStackVariables()) {
                int offset = variable.getStackOffset();
                if (offset >= -0x110 && offset <= -0x11) {
                    frame.clearVariable(offset);
                }
            }
            frame.createVariable("truncated_name", -0x110, truncatedName, SourceType.USER_DEFINED);
        }
    }

    private void applyNamesAndPrototypes() throws Exception {
        DataType typePtr = pointer(typeNode), symbolPtr = pointer(symbolNode);
        DataType functionTypePtr = pointer(functionType), functionSymbolPtr = pointer(functionSymbol);
        DataType linkerSymbolPtr = pointer(linkerSymbol), namedTypePtr = pointer(namedType);
        prototype(0x00401213L, "runtimeUnsigned64Divide", UnsignedLongLongDataType.dataType,
            "Unsigned 64-bit division: dividend low/high in EAX/EDX, divisor low/high at stack +4/+8, quotient in EDX:EAX, RET 8.",
            regParam("dividend_low", uintType, "EAX"), regParam("dividend_high", uintType, "EDX"),
            stackParam("divisor_low", uintType, 4), stackParam("divisor_high", uintType, 8));
        prototype(0x004012d6L, "runtimeUnsigned64Remainder", UnsignedLongLongDataType.dataType,
            "Unsigned 64-bit remainder: dividend low/high in EAX/EDX, divisor low/high at stack +4/+8, remainder in EDX:EAX, RET 8.",
            regParam("dividend_low", uintType, "EAX"), regParam("dividend_high", uintType, "EDX"),
            stackParam("divisor_low", uintType, 4), stackParam("divisor_high", uintType, 8));
        prototype(0x0043dbc8L, "compilerTypesEquivalent", uintType,
            "Recursive compiler type-equivalence predicate returning a zero/one uint32 in EAX; EAX/EDX are lhs/rhs BccTypeNode and ECX selects qualifier compatibility mode.",
            regParam("lhs", typePtr, "EAX"), regParam("rhs", typePtr, "EDX"), regParam("mode", uintType, "ECX"));
        prototype(0x0043db94L, "compilerFunctionAllowsPrototypeMismatch", boolType,
            "Walks the EAX function type's parameters and accepts the compiler's prototyped/unprototyped comparison exception only when no disallowed parameter kind is present.",
            regParam("function_type", functionTypePtr, "EAX"));
        prototype(0x0043e340L, "compilerFunctionShapesEquivalent", boolType,
            "Compares return types, masked function flags, calling convention, and parallel parameter lists after optionally skipping the distinguished leading metadata node.",
            regParam("lhs", functionTypePtr, "EAX"), regParam("rhs", functionTypePtr, "EDX"));
        prototype(0x00473130L, "compilerTemplateBindingsEquivalent", boolType,
            "Walks parallel template binding lists, comparing type bindings through compilerTypesEquivalent and non-type value records through compilerTemplateValuesEquivalent.",
            regParam("lhs_binding", pointer(templateBinding), "EAX"),
            regParam("rhs_binding", pointer(templateBinding), "EDX"));
        prototype(0x0047302cL, "compilerTemplateValueKindHasRecursivePayload", uintType,
            "Returns the 56-entry recursive-payload classification byte for a signed 16-bit template value kind below 0x38.",
            regParam("value_kind", uintType, "EAX"));
        prototype(0x00473044L, "compilerTemplateValuesEquivalent", boolType,
            "Recursively compares template value nodes by kind and their scalar or next/child payload overlay.",
            regParam("lhs_value", pointer(templateValue), "EAX"),
            regParam("rhs_value", pointer(templateValue), "EDX"));
        prototype(0x00443b7cL, "createExceptionHelperIdentifier", pointer(identifierRecord),
            "Builds _$ + helper_tag + least-significant-first base-26 A..Z serial digits + $, then either prefixes/encodes the owning C++ symbol through mangleEncodeTemplateStaticHelper or appends the raw identifier, and interns the result. Exception-backend callers supply FL, CH, Catch, DC, TL, and ECT tags.",
            regParam("symbol", symbolPtr, "EAX"), regParam("helper_tag", charPtr, "EDX"));
        prototype(0x00452a50L, "compilerFindOrCreateVirtualThunkSymbol", symbolPtr,
            "Finds or creates a virtual-thunk metadata record. The source symbol's function type supplies dispatch_kind from BccFunctionType.calling_convention at offset 0x0a.",
            regParam("source_symbol", symbolPtr, "EAX"));
        prototype(0x00455298L, "compilerResolveThunkAdjustmentRecord", pointer(thunkAdjustmentRecord),
            "Walks the EAX owner chain until the backend lookup returns the record whose +0x2c adjustment is copied into virtual-thunk metadata.",
            regParam("owner", pointer(ownerRecord), "EAX"));
        prototype(0x0044c0a8L, "compilerLookupThunkAdjustmentRecord", pointer(thunkAdjustmentRecord),
            "Looks up the EDX owner in the EAX backend table and returns its virtual-thunk adjustment record or null.",
            regParam("table", pointer(thunkAdjustmentTable), "EAX"), regParam("owner", pointer(ownerRecord), "EDX"));
        prototype(0x0045041cL, "compilerComputeThunkParameterAdjustment", UnsignedLongLongDataType.dataType,
            "Walks the EAX function symbol's function type and parameters; the low 32-bit accumulated size is copied into virtual-thunk metadata adjustment_10.",
            regParam("source_symbol", functionSymbolPtr, "EAX"));
        prototype(0x00450814L, "compilerEmitVirtualTableEntries", voidType,
            "The sole caller supplies the owner and the pending near/far work list. In backend emission mode 3 this appends $vsn or $vsf to owner->distinguished_symbol through mangleEncodeSymbolWithSuffix, assigns a backend symbol index, then emits every virtual-table entry and thunk adjustment.",
            regParam("owner", pointer(ownerRecord), "EAX"),
            regParam("entries", pointer(virtualTableWorkItem), "EDX"),
            regParam("far_variant", uintType, "ECX"));
        standardPrototype(0x004809a0L, "runtimeStrcpy", "__cdecl", charPtr,
            "C strcpy implementation: copies through the source NUL and returns destination.",
            dynamicParam("destination", charPtr), dynamicParam("source", charPtr));
        standardPrototype(0x00480910L, "runtimeStrcat", "__cdecl", charPtr,
            "C strcat implementation used to append the raw symbol spelling to a generated helper prefix.",
            dynamicParam("destination", charPtr), dynamicParam("source", charPtr));
        standardPrototype(0x004784b4L, "internIdentifier", "__stdcall", pointer(identifierRecord),
            "Interns one NUL-terminated compiler identifier spelling; the returned record stores its flexible spelling at offset 0x0e.",
            dynamicParam("spelling", charPtr));
        standardPrototype(0x004809d0L, "runtimeStrlen", "__cdecl", uintType,
            "C strlen implementation using REPNE SCASB.", dynamicParam("text", charPtr));
        standardPrototype(0x004862b4L, "runtimeUnsignedToAscii", "__cdecl", charPtr,
            "Unsigned 32-bit integer-to-ASCII wrapper; forwards value, destination, radix, signed-decimal flag, and lowercase digit base.",
            dynamicParam("value", uintType), dynamicParam("destination", charPtr), dynamicParam("radix", uintType));
        standardPrototype(0x00480894L, "runtimeMemmove", "__cdecl", PointerDataType.dataType,
            "C memmove implementation used to copy at most 255 linker-name bytes into the local truncation buffer.",
            dynamicParam("destination", PointerDataType.dataType),
            dynamicParam("source", PointerDataType.dataType), dynamicParam("count", uintType));
        standardPrototype(0x00485eecL, "runtimeToLower", "__cdecl", intType,
            "C tolower implementation used by the legacy Pascal-style linker-name paths.",
            dynamicParam("ch", intType));
        prototype(0x00405218L, "emitCompilerTextByte", voidType,
            "Byte sink used by emitTextualLinkerName; the low EAX byte is appended to compiler text output.",
            regParam("ch", uintType, "EAX"));
        prototype(0x00406ec0L, "appendObjectOutputByte", voidType,
            "Byte sink used by emitLengthPrefixedLinkerName; the low EAX byte is appended to object output.",
            regParam("ch", uintType, "EAX"));
        prototype(0x0044edb0L, "emitEightReverseHexNibbles", voidType,
            "Emits exactly eight hexadecimal nibbles from value, least-significant nibble first, through callback.",
            regParam("value", uintType, "EAX"), regParam("emit_byte", emitByteCallbackPtr, "EDX"));
        prototype(0x0044ee20L, "emitTextualLinkerName", voidType,
            "Selects encoded or source spelling, truncates to 255 bytes, applies legacy decoration/lowercasing rules, and emits bytes through the EDX callback.",
            regParam("symbol", linkerSymbolPtr, "EAX"),
            regParam("emit_byte", emitByteCallbackPtr, "EDX"));
        prototype(0x0044ef6cL, "emitTextualLinkerNameToCompilerOutput", voidType,
            "Wrapper that forwards the EAX symbol to emitTextualLinkerName with emitCompilerTextByte.",
            regParam("symbol", linkerSymbolPtr, "EAX"));
        prototype(0x0044f398L, "shouldUseEncodedLinkerName", boolType,
            "Returns whether the EAX symbol takes the encoded-linker-name path under current compiler flags and scope state.",
            regParam("symbol", linkerSymbolPtr, "EAX"));
        prototype(0x0044f460L, "emitLengthPrefixedLinkerName", voidType,
            "Selects encoded or source spelling, truncates to 255 bytes, emits the object-format length/decorators, then emits name bytes through the EDX callback.",
            regParam("symbol", linkerSymbolPtr, "EAX"),
            regParam("emit_byte", emitByteCallbackPtr, "EDX"));
        prototype(0x0044f594L, "emitLengthPrefixedLinkerNameToObject", voidType,
            "Wrapper that forwards the EAX symbol to emitLengthPrefixedLinkerName with appendObjectOutputByte.",
            regParam("symbol", linkerSymbolPtr, "EAX"));
        prototype(0x0044f5a0L, "emitOrdinaryLengthPrefixedLinkerNameToObject", voidType,
            "Temporarily selects ordinary linker-name mode around the object-output wrapper.",
            regParam("symbol", linkerSymbolPtr, "EAX"));
        prototype(0x0045c6e0L, "buildCurrentFunctionSerialLinkerName", charPtr,
            "Returns arena-allocated decimal(current-function serial) concatenated with the current function linker name, or null when no current function exists.");
        prototype(0x0047f678L, "compilerArenaAllocate", PointerDataType.dataType,
            "Allocates EAX bytes from compiler arena class EDX and returns one pointer in EAX.",
            regParam("size", uintType, "EAX"), regParam("arena_class", uintType, "EDX"));
        prototype(0x00471070L, "mangleClearExplicitConventionMode", voidType,
            "Clears the flag that forces otherwise-implicit calling-convention tokens.");
        prototype(0x00471078L, "mangleAppendByte", voidType,
            "Appends the low byte of EAX to the bounded 8192-byte mangling buffer.", regParam("ch", uintType, "EAX"));
        prototype(0x00471090L, "mangleAppendString", voidType,
            "Appends a NUL-terminated spelling through mangleAppendByte.", regParam("text", charPtr, "EAX"));
        prototype(0x004710a8L, "mangleAppendHexInteger", voidType,
            "Emits one to four uppercase hexadecimal digits from the low 16 bits; no sign branch exists.", regParam("value", uintType, "EAX"));
        prototype(0x00471110L, "mangleEmitScopeChain", voidType,
            "Recursively emits qualified scopes separated by @.", regParam("scope", pointer(scopeNode), "EAX"), regParam("force_separator", intType, "EDX"));
        prototype(0x00471164L, "mangleEmitIdentifier", voidType,
            "Emits an ordinary identifier or a %...% template identifier.", regParam("identifier", symbolPtr, "EAX"));
        prototype(0x004711a8L, "mangleAppendDecimalLength", voidType,
            "Emits an unsigned decimal byte length into the name buffer.", regParam("length", uintType, "EAX"));
        prototype(0x004711d8L, "mangleAppendUnsigned64Decimal", voidType,
            "Emits the nonzero decimal digits of a uint64 template value and destructively reduces it to zero; called only by the $j branch at 0x00471e52.",
            regParam("value", pointer(UnsignedLongLongDataType.dataType), "EAX"));
        prototype(0x004712b4L, "mangleEmitQualifiedSymbol", voidType,
            "Emits symbol scope, local discriminator, and identifier.", regParam("symbol", symbolPtr, "EAX"));
        prototype(0x00471320L, "mangleEmitAtAndScope", voidType,
            "Emits leading @ and the optional qualified scope.", regParam("symbol", symbolPtr, "EAX"), regParam("force_separator", intType, "EDX"));
        prototype(0x00471370L, "mangleEmitScopedIdentifier", voidType,
            "Emits leading @, optional scope, and a separately supplied identifier.", regParam("symbol", symbolPtr, "EAX"),
            regParam("identifier", PointerDataType.dataType, "EDX"), regParam("force_separator", intType, "ECX"));
        prototype(0x00471384L, "mangleEmitLengthPrefixedTypeName", voidType,
            "Reserves six bytes, emits a qualified type name, then installs its exact decimal payload length.", regParam("type", namedTypePtr, "EAX"));
        prototype(0x004714e0L, "mangleEmitCallingConvention", voidType,
            "Emits q plus the BCC calling-convention token when required.", regParam("function_type", functionTypePtr, "EAX"));
        prototype(0x00471580L, "mangleEmitType", voidType,
            "Recursive encoder for the complete BCC32 Win32 type grammar.", regParam("type", typePtr, "EAX"));
        prototype(0x00471784L, "mangleEmitParameterTypes", voidType,
            "Emits function arguments with a 36-entry repeated-type table.", regParam("function_type", functionTypePtr, "EAX"));
        prototype(0x004718a4L, "mangleEmitOperatorName", voidType,
            "Maps a compiler operator opcode to the canonical Borland token table.", regParam("symbol", symbolPtr, "EAX"), regParam("operator_record", pointer(operatorRecord), "EDX"));
        prototype(0x00471b68L, "mangleEmitSpecialOperatorName", voidType,
            "Emits constructor/destructor/new/delete and other $b special names.", regParam("symbol", symbolPtr, "EAX"), regParam("operator_record", pointer(operatorRecord), "EDX"));
        prototype(0x00471cb8L, "mangleEmitConversionOperator", voidType,
            "Emits $o followed by the conversion target type.", regParam("symbol", symbolPtr, "EAX"), regParam("target_type", typePtr, "EDX"));
        prototype(0x00471ce0L, "mangleEmitFunctionNameAndSignature", voidType,
            "Dispatches ordinary, operator, constructor, destructor, and conversion function names.",
            regParam("scope_symbol", symbolPtr, "EAX"), regParam("function_symbol", functionSymbolPtr, "EDX"),
            regParam("use_alternate_kind", intType, "ECX"));
        prototype(0x00471da0L, "mangleEmitTemplateArguments", voidType,
            "Emits template argument productions i, j, m, g, and t.", regParam("template_symbol", symbolPtr, "EAX"));
        prototype(0x00471f08L, "mangleEmitVirtualThunk", voidType,
            "Locates the six-dword virtual-thunk record and emits @$vc metadata.", regParam("symbol", symbolPtr, "EAX"));
        prototype(0x00471f90L, "mangleEncodeSymbol", voidType,
            "Top-level BCC32 compiler symbol encoder dispatch.", regParam("symbol", symbolPtr, "EAX"));
        prototype(0x0047206cL, "mangleShortenIdentifier", voidType,
            "Shortens names beyond limit-4 and appends four base-63 digest digits.", regParam("limit", uintType, "EAX"), regParam("name", charPtr, "EDX"));
        prototype(0x004720dcL, "mangleComputeParameterSlotBytes", uintType,
            "Counts a function symbol's parameter-list nodes and returns four bytes per node for legacy linker decoration.", regParam("symbol", functionSymbolPtr, "EAX"));
        prototype(0x004720f8L, "mangleBuildLinkerName", charPtr,
            "Compiler-facing linker-name builder: selects C linkage spelling or the semantic C++ encoder and applies the 255-byte limit.", regParam("symbol", linkerSymbolPtr, "EAX"));
        prototype(0x004721a0L, "mangleBuildLinkerNameWithParameterBytes", charPtr,
            "Temporarily enables the legacy @decimal-parameter-byte suffix path around mangleBuildLinkerName.", regParam("symbol", symbolPtr, "EAX"));
        prototype(0x004721b8L, "mangleEncodeSymbolWithSuffix", charPtr,
            "Encodes a C++ symbol, appends a caller-provided suffix, and applies the 255-byte shortener.", regParam("symbol", symbolPtr, "EAX"), regParam("suffix", charPtr, "EDX"));
        prototype(0x004721e8L, "mangleEncodeTemplateStaticHelper", charPtr,
            "Emits @ plus the caller-supplied structured helper prefix plus the ordinary encoded symbol, then applies the 255-byte shortener. Known callers supply _$cf$ and generated _$<exception-tag><reverse-base26-serial>$ families.", regParam("symbol", symbolPtr, "EAX"), regParam("prefix", charPtr, "EDX"));
        prototype(0x00472228L, "mangleEncodeTypedDescriptor", charPtr,
            "Initializes the buffer and emits @$xt$ or @$xp$ plus a semantic type payload.",
            regParam("type", typePtr, "EAX"), regParam("qualifiers", uintType, "EDX"), regParam("prefix", charPtr, "ECX"));

        label(0x004e190cL, "g_mangleBuffer", new ArrayDataType(CharDataType.dataType, 8192, 1));
        label(0x004e3910L, "g_mangleCursor", charPtr);
        label(0x004e390cL, "g_mangleBufferLimit", CharDataType.dataType);
        label(0x004e3914L, "g_forceExplicitCallingConvention", intType);
        label(0x004e3918L, "g_emitParameterByteSuffix", intType);
        label(0x004bbd0cL, "g_virtualThunkRecords", pointer(thunkRecord));
        label(0x0049b77fL, "g_mangleDigestAlphabet", new ArrayDataType(CharDataType.dataType, 64, 1));
        label(0x0049b6fcL, "g_primitiveTypeTokenTable", new ArrayDataType(charPtr, 25, 4));
        label(0x0049b760L, "g_hexDigits", new ArrayDataType(CharDataType.dataType, 17, 1));
        label(0x0049b774L, "g_backReferenceDigits", charPtr);
        label(0x0049b778L, "g_virtualThunkPrefix", new ArrayDataType(CharDataType.dataType, 7, 1));
        labelOnly(0x0049b77cL, "g_virtualThunkVersionCharacter");
        label(0x0049b7bfL, "g_primitiveTypeTokenStrings", new ArrayDataType(CharDataType.dataType, 0x40, 1));
        label(0x0049b8fcL, "g_templateValueRecursiveKindTable", new ArrayDataType(byteType, 0x38, 1));
        labelOnly(0x0049b826L, "g_operatorToken_add");
        label(0x0049b827L, "g_operatorTokenStrings", new ArrayDataType(CharDataType.dataType, 0xc0, 1));
        label(0x0049b8e9L, "g_operatorToken_arow", new ArrayDataType(CharDataType.dataType, 5, 1));

        labelOnly(0x004b7318L, "g_specialScopeSpelling");
        label(0x004b7338L, "g_emptyIdentifierKind", PointerDataType.dataType);
        label(0x004b7344L, "g_templateIdentifierKind", PointerDataType.dataType);
        label(0x004b7348L, "g_virtualThunkIdentifierKind", PointerDataType.dataType);
        label(0x004b7354L, "g_typedDescriptorIdentifierKind", PointerDataType.dataType);
        label(0x004b735cL, "g_specialScopeIdentifierKind", PointerDataType.dataType);
        label(0x004b7360L, "g_distinguishedOperatorRecord", pointer(operatorRecord));
        label(0x004dd0ecL, "g_constructorOperatorRecord", pointer(operatorRecord));
        label(0x004dd0f0L, "g_destructorOperatorRecord", pointer(operatorRecord));
        label(0x00494440L, "g_prefixLegacyNameWithUnderscore", byteType);
        label(0x004944f6L, "g_suppressImplicitCallingConvention", byteType);
        label(0x004dd0b8L, "g_enableCppLinkerNames", byteType);
        label(0x004e1582L, "g_disableIdentityValueTypeEquality", byteType);
        label(0x004bc49cL, "g_virtualThunkIdentifierContext", PointerDataType.dataType);
        label(0x004bbc74L, "g_virtualThunkSymbolContext", PointerDataType.dataType);
        label(0x004e9118L, "g_nextBackendSymbolIndex", uintType);
        label(0x00494495L, "g_backendEmissionMode", byteType);
        label(0x0049440bL, "g_rejectSmallKindsForPrototypeMismatch", byteType);
        label(0x004dd2dcL, "g_ignoredFunctionShapeParameterMetadata", pointer(parameterMetadata));
        label(0x0049441aL, "g_emitDebugInformation", byteType);
        label(0x004bbcecL, "g_generatedSymbolCount", uintType);
        label(0x004bce48L, "g_pendingNearVtableEntries", pointer(virtualTableWorkItem));
        label(0x004bce4cL, "g_pendingFarVtableEntries", pointer(virtualTableWorkItem));
        label(0x00493b08L, "g_virtualTableFarSuffix", new ArrayDataType(CharDataType.dataType, 5, 1));
        label(0x00493b0dL, "g_virtualTableNearSuffix", new ArrayDataType(CharDataType.dataType, 5, 1));
        label(0x004bbcf0L, "g_generatedIdentifierSerial", uintType);
        label(0x004dd45cL, "g_sharedTextScratchBuffer",
            new ArrayDataType(CharDataType.dataType, 256, 1));
        label(0x004dd2e0L, "g_thunkAdjustmentLookupTable", PointerDataType.dataType);
        label(0x004e1568L, "g_specialUnprefixedLinkerSymbol", linkerSymbolPtr);
        label(0x00493a98L, "g_useOrdinaryLinkerNameMode", uintType);
        label(0x004bbbb8L, "g_currentFunctionSymbol", linkerSymbolPtr);
        label(0x004b79d8L, "g_currentFunctionSerial", uintType);
        label(0x004b7314L, "g_linkerNameExemptScopeMarker", PointerDataType.dataType);
        label(0x004b7344L, "g_templateIdentifierKind", pointer(identifierRecord));
        label(0x004b7348L, "g_virtualThunkIdentifierKind", pointer(identifierRecord));
        label(0x004b7354L, "g_typedDescriptorIdentifierKind", pointer(identifierRecord));
    }

    private void applyLocalNames() throws Exception {
        renameDecompilerLocals(0x0044c0a8L,
            "pBVar1", "primary_record", "record_cursor", "alternate_record",
            "iVar2", "owner_key");
        renameDecompilerLocals(0x00455298L, "pBVar1", "adjustment_record", "puVar1", "adjustment_record");
        renameDecompilerLocals(0x0045041cL,
            "uVar1", "return_type_kind", "pBVar2", "function_type",
            "pBVar3", "parameter", "uVar4", "size_context",
            "bVar1", "calling_convention", "sVar2", "return_type_kind",
            "iVar3", "function_type", "puVar4", "parameter",
            "bVar5", "remember_tail_adjustment", "iVar6", "special_return_matches",
            "uVar7", "parameter_size", "uVar8", "pascal_convention_bit",
            "uVar9", "total_parameter_size", "local_18", "saved_tail_size");
        renameDecompilerLocals(0x00452a50L,
            "uVar1", "owner_flags", "iVar2", "adjustment_08_value",
            "pBVar3", "existing_thunk_record",
            "adjustment_08", "adjustment_source_record",
            "pBVar1", "owner_record", "uVar2", "owner_flags_or_backend_index",
            "iVar3", "adjustment_08", "pBVar4", "thunk_record",
            "pcVar5", "linker_name", "uVar6", "adjustment_0c",
            "bVar7", "format_version_is_2", "uVar8", "adjustment_10",
            "bVar1", "dispatch_kind", "symbol", "generated_symbol");
        renameDecompilerLocals(0x0043dbc8L,
            "uVar1", "lhs_function_shape", "uVar2", "rhs_function_shape",
            "pBVar3", "rhs_template_instance", "pBVar4", "template_declaration",
            "psVar5", "lhs_closure_metadata", "psVar6", "rhs_closure_metadata",
            "cVar7", "nested_mode", "bVar8", "nested_match",
            "uVar9", "lhs_masked_function_shape", "uVar13", "rhs_masked_function_shape",
            "iVar10", "compatibility_result", "iVar2", "prototype_mismatch_allowed",
            "uVar11", "parameter_types_equal", "uVar3", "mode_high_bits",
            "bVar1", "template_bindings_equal",
            "pBVar14", "lhs_related", "pBVar16", "rhs_related",
            "pBVar1", "lhs_template_instance",
            "puVar15", "lhs_parameter", "puVar17", "rhs_parameter",
            "local_18", "comparison_mode");
        renameDecompilerLocals(0x0043db94L,
            "puVar1", "parameter", "pBVar2", "parameter",
            "uVar1", "parameter_type_kind", "uVar2", "parameter_type_kind");
        renameDecompilerLocals(0x0043e340L,
            "pBVar1", "lhs_parameter", "pBVar2", "rhs_parameter",
            "pBVar4", "lhs_parameter", "pBVar5", "rhs_parameter",
            "uVar1", "lhs_masked_flags", "uVar2", "rhs_masked_flags",
            "uVar3", "nested_types_equal", "iVar1", "types_equal");
        renameDecompilerLocals(0x00473130L,
            "pBVar1", "lhs_binding", "pBVar2", "rhs_binding",
            "uVar1", "types_equal", "uVar3", "bindings_equal", "iVar1", "bindings_equal");
        renameDecompilerLocals(0x0047302cL,
            "sVar1", "value_kind", "uVar2", "has_recursive_payload");
        renameDecompilerLocals(0x00473044L,
            "pBVar1", "lhs_value", "pBVar2", "rhs_value",
            "pBVar3", "lhs_value_cursor", "uVar1", "node_kind",
            "bVar2", "child_values_equal", "uVar3", "value_kind",
            "iVar1", "values_equal");
        renameDecompilerLocals(0x00443b7cL,
            "cVar1", "tag_byte", "uVar2", "serial_remaining",
            "pcVar1", "digit_output_cursor", "pBVar2", "interned_identifier",
            "pcVar3", "write_cursor", "pcVar4", "final_digit_position");
        renameDecompilerLocals(0x00450814L,
            "uVar3", "backend_symbol_index", "iVar1", "parameter_adjustment",
            "piVar2", "next_entry", "pBVar2", "next_entry",
            "pBVar1", "generated_symbol", "source_symbol", "source_function",
            "pcVar3", "linker_name", "pcVar4", "suffix_or_linker_name",
            "this", "entry_emission_context");
        renameDecompilerLocals(0x00471090L, "bVar1", "ch");
        renameDecompilerLocals(0x00471110L, "scope_00", "current_scope");
        renameDecompilerLocals(0x00471164L, "iVar1", "identifier_kind", "puVar1", "identifier_kind");
        renameDecompilerLocals(0x004711a8L, "iVar1", "digit_count");
        renameDecompilerLocals(0x004711d8L, "local_14", "digit", "local_c", "decimal_divisor",
            "uVar1", "division_low", "uVar2", "division_high", "uVar3", "division_result",
            "uVar4", "remainder", "in_ECX", "division_scratch_0", "extraout_ECX", "division_scratch_1",
            "extraout_ECX_00", "division_scratch_2", "extraout_ECX_01", "division_scratch_3",
            "cVar1", "quotient_digit");
        renameDecompilerLocals(0x004712b4L, "pBVar1", "declaration", "iVar2", "enclosing_declaration",
            "psVar3", "enclosing_type", "text", "local_discriminator");
        renameDecompilerLocals(0x00471320L, "uVar1", "separator_value", "bVar2", "scope_forces_separator");
        renameDecompilerLocals(0x00471384L, "puVar1", "identifier_record", "pBVar2", "related_type",
            "pcVar3", "length_field", "pcVar4", "payload_start", "uVar5", "payload_length",
            "iVar6", "length_digit_count", "uVar1", "payload_size");
        renameDecompilerLocals(0x00471580L, "bVar1", "qualifier_flags", "uVar2", "type_kind", "uVar3", "token",
            "uVar1", "emitted_token");
        renameDecompilerLocals(0x00471784L, "bVar1", "parameter_flags", "type", "parameter_type",
            "puVar2", "parameter", "uVar3", "back_reference_count", "uVar4", "candidate_index",
            "uVar5", "types_equal", "iVar1", "types_equal", "auStack_a0", "back_reference_types",
            "local_EDI_177", "candidate");
        renameDecompilerLocals(0x004718a4L, "text", "operator_token");
        renameDecompilerLocals(0x00471b68L, "bVar1", "operator_code", "text", "operator_token");
        renameDecompilerLocals(0x00471ce0L, "uVar1", "function_kind");
        renameDecompilerLocals(0x00471da0L, "pBVar1", "instance", "pBVar2", "binding",
            "pBVar3", "formal", "pBVar4", "value_record", "identifier", "member_identifier");
        renameDecompilerLocals(0x00471f08L, "iVar1", "copy_dwords_remaining", "pBVar2", "record_cursor",
            "puVar3", "copy_destination", "auStack_20", "thunk_header", "local_10", "field_10",
            "local_c", "dispatch_kind", "local_b", "format_version");
        renameDecompilerLocals(0x00471f90L, "function_type", "symbol_type", "iVar1", "owner_record",
            "force_separator", "separator_flags", "symbol_00", "scope_symbol", "prefix", "descriptor_prefix");
        renameDecompilerLocals(0x0047206cL, "bVar1", "discarded_byte", "uVar2", "original_length",
            "uVar3", "tail_offset", "pbVar4", "discarded", "uVar5", "digest_sum", "uVar1", "digest_digit_index");
        renameDecompilerLocals(0x004720dcL, "puVar1", "parameter", "pBVar1", "current_parameter",
            "iVar2", "parameter_count");
        renameDecompilerLocals(0x004720f8L, "length", "parameter_bytes");
        renameDecompilerLocals(0x004721a0L, "pcVar1", "name");
        renameDecompilerLocals(0x0044edb0L, "iVar1", "nibbles_remaining");
        renameDecompilerLocals(0x0044ee20L,
            "iVar1", "use_encoded_name", "text", "name_cursor",
            "local_114", "name_length", "local_110", "truncated_name",
            "bVar1", "encoded_name_selected", "iVar2", "use_encoded_name", "ch", "name_length");
        renameDecompilerLocals(0x0044f398L, "pBVar1", "identifier_record");
        renameDecompilerLocals(0x0044f460L,
            "iVar1", "use_encoded_name", "text", "name_cursor",
            "uVar2", "name_length", "local_110", "truncated_name",
            "bVar1", "encoded_name_selected", "iVar2", "use_encoded_name", "uVar3", "name_length");
        renameDecompilerLocals(0x0045c6e0L,
            "pcVar1", "result", "text", "linker_name",
            "uVar2", "linker_name_length", "local_1c", "serial_text",
            "destination", "result", "uVar1", "serial_length",
            "allocated_result", "linker_name_length");
        retypeDecompilerLocal(0x00471164L, "identifier_kind", pointer(identifierRecord));
        retypeDecompilerLocal(0x0043dbc8L, "lhs_parameter", pointer(parameterNode));
        retypeDecompilerLocal(0x0043dbc8L, "rhs_parameter", pointer(parameterNode));
        retypeDecompilerLocal(0x00471384L, "identifier_record", pointer(identifierRecord));
        retypeDecompilerLocal(0x004712b4L, "enclosing_declaration", pointer(enclosingDeclaration));
        retypeDecompilerLocal(0x004712b4L, "enclosing_type", pointer(enclosingType));
        retypeDecompilerLocal(0x00471784L, "parameter", pointer(parameterNode));
        retypeDecompilerLocal(0x00471784L, "parameter_type", pointer(typeNode));
        retypeDecompilerLocal(0x00471784L, "back_reference_types",
            new ArrayDataType(pointer(typeNode), 36, 4));
        retypeDecompilerLocal(0x00471784L, "types_equal", boolType);
        retypeDecompilerLocal(0x00471784L, "candidate", pointer(pointer(typeNode)));
        retypeDecompilerLocal(0x004720dcL, "parameter", pointer(parameterNode));
        retypeDecompilerLocal(0x004720dcL, "current_parameter", pointer(parameterNode));
        retypeDecompilerLocal(0x00471da0L, "member_identifier", pointer(symbolNode));
        retypeDecompilerLocal(0x00471f90L, "owner_record", pointer(ownerRecord));
        retypeDecompilerLocal(0x0045c6e0L, "serial_text",
            new ArrayDataType(CharDataType.dataType, 20, 1));
    }

    public void run() throws Exception {
        buildTypes();
        applyNamesAndPrototypes();
        applyThunkStackRecord();
        applyLinkerStackBuffers();
        applyLocalNames();
        println("Applied BCC32 mangler semantic names, structures, globals, and register-backed prototypes.");
    }
}
