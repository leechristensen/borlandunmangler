// Machine-checks the implementation-relevant findings in
// BCC32_FULL_BINARY_DECOMP_AUDIT_20260715.md against the persisted database.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Symbol;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class GroundFullBinaryDecompAudit extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decompiler;
    private int checks;

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new IllegalArgumentException("expected one output-file argument");
        }
        out = new PrintWriter(new OutputStreamWriter(
            new FileOutputStream(new File(getScriptArgs()[0])), StandardCharsets.UTF_8));
        decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        require(decompiler.openProgram(currentProgram), "decompiler opens program");

        out.println("program=" + currentProgram.getName());
        out.println("sha256=" + currentProgram.getExecutableSHA256());

        String parameters = decompile(0x00471784L, "mangleEmitParameterTypes");
        require(parameters.contains("(function_type->qualifiers & 4) != 0"),
            "variadic flag gates terminator");
        require(parameters.contains("mangleAppendByte(0x65)"),
            "argument-list writer emits e terminator");

        String types = decompile(0x00471580L, "mangleEmitType");
        require(!types.contains("mangleAppendByte(0x65)"),
            "recursive type writer has no bare e production");
        require(types.contains("case 0x14:"), "kind-0x14 type case exists");
        require(types.contains("g_primitiveTypeTokenStrings + 0x39"),
            "kind-0x14 reference selects um token");
        require(types.contains("type = type->related_type"),
            "kind-0x14 recursively emits its related pointee type");
        int kind14Start = types.indexOf("case 0x14:");
        int kind15Start = types.indexOf("case 0x15:", kind14Start);
        require(kind14Start >= 0 && kind15Start > kind14Start,
            "kind-0x14 decompilation region is bounded");
        String kind14 = types.substring(kind14Start, kind15Start);
        require(!kind14.contains("mangleAppendByte(0x78)") &&
                !kind14.contains("mangleAppendByte(0x77)"),
            "kind-0x14 emits no direct x/w qualifiers");

        Symbol scratch = currentProgram.getSymbolTable().getPrimarySymbol(toAddr(0x004dd45cL));
        require(scratch != null, "shared scratch-buffer symbol exists");
        require(scratch.getName().equals("g_sharedTextScratchBuffer"),
            "shared scratch-buffer name is not linker-specific");

        out.println("checks=" + checks);
        out.println("result=PASS");
        out.close();
        decompiler.dispose();
        println("FULL_BINARY_GROUNDING PASS checks=" + checks +
            " output=" + getScriptArgs()[0]);
    }

    private String decompile(long address, String expectedName) throws Exception {
        Function function = getFunctionAt(toAddr(address));
        require(function != null, String.format("function exists at %08x", address));
        require(function.getName().equals(expectedName),
            String.format("%08x name=%s", address, expectedName));
        DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
        require(result.decompileCompleted(), String.format("%08x decompiles", address));
        return result.getDecompiledFunction().getC();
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
