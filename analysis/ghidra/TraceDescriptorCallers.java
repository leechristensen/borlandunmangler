// Decompiles every caller of the BCC32 xt/xp descriptor selector.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.HashSet;

public class TraceDescriptorCallers extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        long target = getScriptArgs().length == 0
            ? 0x00435accL
            : Long.decode(getScriptArgs()[0]);
        ReferenceIterator references = currentProgram.getReferenceManager()
            .getReferencesTo(toAddr(target));
        HashSet<Address> seen = new HashSet<>();
        while (references.hasNext()) {
            Reference reference = references.next();
            Function function = getFunctionContaining(reference.getFromAddress());
            if (function == null || !seen.add(function.getEntryPoint())) continue;
            println("FUNCTION " + function.getEntryPoint());
            DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
            println(result.getDecompiledFunction().getC());
        }
        decompiler.dispose();
    }
}
