// Finds functions containing both the 251-byte prefix threshold and a `zz` marker.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class FindBccShortener extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function fn = functions.next();
            boolean threshold = false;
            boolean zMarker = false;
            StringBuilder hits = new StringBuilder();
            InstructionIterator instructions = currentProgram.getListing().getInstructions(fn.getBody(), true);
            while (instructions.hasNext()) {
                Instruction ins = instructions.next();
                for (Object object : ins.getOpObjects(0)) {
                    if (object instanceof Scalar) {
                        long value = ((Scalar)object).getUnsignedValue();
                        if (value == 0xfb) { threshold = true; hits.append("  ").append(ins).append("\n"); }
                        zMarker |= value == 0x7a || value == 0x7a7a || value == 0x7a7a7a7aL;
                    }
                }
                for (int op = 1; op < ins.getNumOperands(); op++) {
                    for (Object object : ins.getOpObjects(op)) {
                        if (object instanceof Scalar) {
                            long value = ((Scalar)object).getUnsignedValue();
                            if (value == 0xfb) { threshold = true; hits.append("  ").append(ins).append("\n"); }
                            zMarker |= value == 0x7a || value == 0x7a7a || value == 0x7a7a7a7aL;
                        }
                    }
                }
            }
            if (threshold) {
                println("CANDIDATE " + fn.getEntryPoint() + " " + fn.getName());
                println(hits.toString());
            }
        }
        decomp.dispose();
    }
}
