// Reports references and containing functions for known BCC32 mangling/config strings.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class TraceBccStrings extends GhidraScript {
    private static final long[] TARGETS = {
        0x004959a0L, // __closure
        0x004959ccL, // __int64 token
        0x00496e15L, // -iN Max. identifier length help line
        0x0049b5c6L, // __int64 diagnostic/display string
        0x0049b5ceL, // unsigned __int64 diagnostic/display string
        0x004942bcL, // token-table slot for __int64
        0x004942e0L, // token-table slot for __closure
        0x0049b500L, // display-table slot for __int64
        0x0049b504L  // display-table slot for unsigned __int64
        ,0x00492139L // encoder spelling "@$xt$"
        ,0x0049b8f4L // second "@$xt$" spelling
    };

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        for (long value : TARGETS) {
            Address target = toAddr(value);
            println("TARGET " + target);
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target);
            while (refs.hasNext()) {
                Reference ref = refs.next();
                Function fn = getFunctionContaining(ref.getFromAddress());
                println("  REF " + ref.getFromAddress() + " " + ref.getReferenceType()
                    + " FN " + (fn == null ? "<none>" : fn.getName() + "@" + fn.getEntryPoint()));
                if (fn != null) {
                    DecompileResults result = decomp.decompileFunction(fn, 60, monitor);
                    if (result.decompileCompleted()) {
                        println(result.getDecompiledFunction().getC());
                    } else {
                        println("  DECOMPILE FAILED: " + result.getErrorMessage());
                    }
                }
            }
        }
        decomp.dispose();
    }
}
