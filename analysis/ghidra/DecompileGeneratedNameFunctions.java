// Decompiles BCC32 functions responsible for compiler-generated names.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileGeneratedNameFunctions extends GhidraScript {
    private static final long[] TARGETS = {
        0x00430b90L, // create template-static construction helper
        0x004721e8L, // emit "@@$cf$@" helper name
        0x00452698L, // emit _STCON%d_ initialization segment helper
        0x00452914L, // emit _STDES%d_ finalization segment helper
        0x00471320L  // leading @ and local discriminator state
    };

    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        for (long address : TARGETS) {
            Function function = getFunctionAt(toAddr(address));
            println("FUNCTION " + toAddr(address) + " "
                + (function == null ? "<missing>" : function.getName()));
            if (function != null) {
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                println(result.decompileCompleted()
                    ? result.getDecompiledFunction().getC()
                    : "DECOMPILE FAILED: " + result.getErrorMessage());
            }
        }
        decompiler.dispose();
    }
}
