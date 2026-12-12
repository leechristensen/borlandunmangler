// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class ExportBccEncoderListing extends GhidraScript {
    public void run() throws Exception {
        long[] addresses = { 0x00430b90L, 0x00471384L, 0x004714e0L, 0x00471580L, 0x00471784L,
            0x004718a4L, 0x00471b68L, 0x00471da0L, 0x004721e8L };
        for (long address : addresses) {
            Function f = getFunctionAt(toAddr(address));
            if (f == null) continue;
            println("FUNCTION " + f.getEntryPoint());
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction i = it.next();
                println(i.getAddress() + "  " + i);
            }
        }
    }
}
