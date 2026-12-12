// Decompiles BCC32's integer formatter used by virtual-thunk names.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class DecompileMangleInteger extends GhidraScript {
    @Override
    public void run() throws Exception {
        Function function = getFunctionAt(toAddr(0x004710a8L));
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        println(decompiler.decompileFunction(function, 60, monitor)
            .getDecompiledFunction().getC());
        InstructionIterator instructions = currentProgram.getListing()
            .getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            println(instruction.getAddress() + "  " + instruction);
        }
        decompiler.dispose();
    }
}
