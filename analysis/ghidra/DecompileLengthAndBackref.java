// Decompiles BCC32 decimal-length and parameter back-reference emitters.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileLengthAndBackref extends GhidraScript {
    private static final long[] TARGETS = { 0x004711a8L, 0x00471384L, 0x00471784L };

    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        for (long address : TARGETS) {
            Function function = getFunctionAt(toAddr(address));
            println("FUNCTION " + toAddr(address));
            DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
            println(result.getDecompiledFunction().getC());
        }
        decompiler.dispose();
    }
}
