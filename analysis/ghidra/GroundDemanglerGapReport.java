// Verifies DEMANGLER_GAP_REPORT_20260715.md claims against the persisted BCC32 program.
// @category BorlandUnmangler

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.io.*;
import java.nio.charset.StandardCharsets;

public class GroundDemanglerGapReport extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decompiler;
    private int checks;

    public void run() throws Exception {
        if (getScriptArgs().length != 1) throw new IllegalArgumentException("expected output file");
        out = new PrintWriter(new OutputStreamWriter(
            new FileOutputStream(getScriptArgs()[0]), StandardCharsets.UTF_8));
        decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");

        out.println("program=" + currentProgram.getName());
        out.println("sha256=" + currentProgram.getExecutableSHA256());
        out.println("image_base=" + currentProgram.getImageBase());

        String type = decompile(0x00471580L, "mangleEmitType");
        require(type.contains("case 0x16:"), "kind-0x16 dispatch exists");
        require(type.contains("mangleEmitParameterTypes((BccFunctionType *)type)"),
            "kind-0x16 emits parameters");
        require(type.contains("mangleAppendByte(0x24)"), "kind-0x16 emits return delimiter");
        require(type.contains("(type->function_flags & 4) != 0"), "post-delimiter x flag exists");
        require(type.contains("(type->function_flags & 8) != 0"), "post-delimiter w flag exists");
        require(type.contains("type = type->related_type"), "post-CV recursion uses related/return type");
        out.println("TYPE16 wire=q<params>$[x][w]<related_type>; database does not label these bits as function-CV");

        String separator = decompile(0x00471320L, "mangleEmitAtAndScope");
        require(separator.contains("scope_forces_separator = (symbol->type->linkage_flags & 0x40) != 0"),
            "scope linkage flag 0x40 controls separator bit 2");
        require(separator.contains("separator_value = separator_value | force_separator"),
            "force separator is ORed");
        require(separator.contains("if (force_separator != 0 || scope_forces_separator)"),
            "separator append is guarded");
        require(separator.contains("mangleAppendByte(separator_value + 0x2f)"),
            "separator base is 0x2f");
        String top = decompile(0x00471f90L, "mangleEncodeSymbol");
        require(top.contains("separator_flags = 4"), "distinguished owner supplies force bit 4");
        out.println("SEPARATOR reachable branch values: scope-only=1, force-only=3, both=5");
        out.println("SEPARATOR slash '/' is impossible here: value zero fails the append guard");

        String operator = decompile(0x004718a4L, "mangleEmitOperatorName");
        require(operator.contains("default:"), "operator default exists");
        require(operator.contains("operator_token = g_primitiveTypeTokenStrings"),
            "operator default selects primitive token pool base");
        require(readCString(0x0049b7bfL).equals("?"), "primitive token pool base string is ?");
        out.println("OPERATOR default wire=$b? confirmed");

        String thunk = decompile(0x00471f08L, "mangleEmitVirtualThunk");
        require(thunk.contains("thunk.format_version + 0x31"), "thunk digit adds ASCII 1");
        require(thunk.contains("thunk.dispatch_kind + 0x41"), "thunk dispatch adds ASCII A");
        String producer = decompile(0x00452a50L, "compilerFindOrCreateVirtualThunkSymbol");
        require(producer.contains("format_version_is_2 = (owner_flags & 0x40) != 0"),
            "real producer derives format from boolean owner flag");
        require(producer.contains("thunk_record->format_version = format_version_is_2"),
            "real producer stores only boolean format 0/1");
        String hex = decompile(0x004710a8L, "mangleAppendHexInteger");
        require(hex.contains("value & 0xffff") ||
                (hex.contains("value & 0xfff0") && hex.contains("value & 0xf")),
            "hex helper reads only low 16-bit nibbles");
        require(!hex.contains("value < 0"), "hex helper has no sign branch");
        out.println("THUNK producer format domain=0/1 -> wire digits 1/2; digit 3+ is outside real producer domain");
        out.println("THUNK numeric wire domain=canonical unsigned low-u16 hex; source sign/high bits are irrecoverable");

        String scope = decompile(0x00471110L, "mangleEmitScopeChain");
        require(scope.contains("g_specialScopeIdentifierKind"), "special scope kind comparison exists");
        require(scope.contains("mangleAppendString(g_specialScopeSpelling)"),
            "special scope spelling pointer is emitted");
        describeBlock(0x004b7318L, "g_specialScopeSpelling");
        describeBlock(0x004b735cL, "g_specialScopeIdentifierKind");

        out.println("checks=" + checks);
        out.println("result=PASS");
        out.close();
        decompiler.dispose();
        println("GROUNDING PASS checks=" + checks + " output=" + getScriptArgs()[0]);
    }

    private String decompile(long address, String expectedName) throws Exception {
        Function function = getFunctionAt(toAddr(address));
        require(function != null, String.format("function exists at %08x", address));
        require(function.getName().equals(expectedName),
            String.format("%08x name=%s", address, expectedName));
        DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
        require(result.decompileCompleted(), String.format("%08x decompiles", address));
        out.printf("FUNCTION %08x %s body=%s..%s%n", address, function.getName(),
            function.getBody().getMinAddress(), function.getBody().getMaxAddress());
        return result.getDecompiledFunction().getC();
    }

    private String readCString(long address) throws Exception {
        StringBuilder value = new StringBuilder();
        Address cursor = toAddr(address);
        while (true) {
            byte b = currentProgram.getMemory().getByte(cursor);
            if (b == 0) return value.toString();
            value.append((char)(b & 0xff));
            cursor = cursor.add(1);
        }
    }

    private void describeBlock(long address, String label) {
        Address target = toAddr(address);
        MemoryBlock block = currentProgram.getMemory().getBlock(target);
        require(block != null, label + " memory block exists");
        out.printf("GLOBAL %s address=%08x block=%s initialized=%s write=%s%n",
            label, address, block.getName(), block.isInitialized(), block.isWrite());
        try {
            byte[] bytes = new byte[16];
            currentProgram.getMemory().getBytes(target, bytes);
            out.printf("GLOBAL %s bytes16=%s%n", label, hexBytes(bytes));
        }
        catch (Exception error) {
            out.printf("GLOBAL %s bytes16=<unreadable:%s>%n", label, error);
        }
        int refs = 0;
        int writes = 0;
        for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(target)) {
            refs++;
            if (reference.getReferenceType().isWrite()) writes++;
            Function owner = getFunctionContaining(reference.getFromAddress());
            out.printf("GLOBAL %s ref from=%s type=%s function=%s%n", label,
                reference.getFromAddress(), reference.getReferenceType(),
                owner == null ? "<none>" : owner.getName());
        }
        out.printf("GLOBAL %s references=%d write_references=%d%n", label, refs, writes);
    }

    private String hexBytes(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }

    private void require(boolean condition, String description) {
        checks++;
        out.println((condition ? "PASS " : "FAIL ") + description);
        if (!condition) {
            out.flush();
            throw new AssertionError(description);
        }
    }
}
