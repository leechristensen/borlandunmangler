// Traces BCC32 compiler-generated symbol spelling literals to their callers.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class TraceGeneratedNameStrings extends GhidraScript {
    private static final long[] TARGETS = {
        0x004920e8L, // "@$cf$"
        0x00492133L, // "@$xp$" descriptor entry literal
        0x0049b8eeL, // "@$xp$" top-level mangler literal
        0x00493b47L, // "_STCON%d_"
        0x00493b51L  // "_STDES%d_"
    };

    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        for (long value : TARGETS) {
            Address target = toAddr(value);
            println("TARGET " + target + " " + getDataAt(target));
            ReferenceIterator references = currentProgram.getReferenceManager().getReferencesTo(target);
            while (references.hasNext()) {
                Reference reference = references.next();
                Function function = getFunctionContaining(reference.getFromAddress());
                println("REF " + reference.getFromAddress() + " FN "
                    + (function == null ? "<none>" : function.getEntryPoint()));
                if (function != null) {
                    DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                    println(result.decompileCompleted()
                        ? result.getDecompiledFunction().getC()
                        : "DECOMPILE FAILED: " + result.getErrorMessage());
                }
            }
        }
        decompiler.dispose();
    }
}
