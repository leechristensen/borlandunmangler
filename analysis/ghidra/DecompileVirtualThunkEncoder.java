// Decompiles and lists BCC32's virtual-thunk name encoder.
// @category BorlandUnmangler

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class DecompileVirtualThunkEncoder extends GhidraScript {
    @Override
    public void run() throws Exception {
        Function function = getFunctionAt(toAddr(0x00471f08L));
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
        println(result.getDecompiledFunction().getC());
        InstructionIterator instructions = currentProgram.getListing()
            .getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            println(instruction.getAddress() + "  " + instruction);
        }
        decompiler.dispose();
    }
}
