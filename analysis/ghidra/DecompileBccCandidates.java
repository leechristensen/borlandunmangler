// @category BorlandUnmangler
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class DecompileBccCandidates extends GhidraScript {
    public void run() throws Exception {
        long[] addresses = { 0x00471078L, 0x00471090L, 0x004710a8L, 0x00471110L,
            0x00471164L, 0x004712b4L, 0x00471320L, 0x004714e0L, 0x00471580L,
            0x004718a4L, 0x00471b68L, 0x00471cb8L, 0x0047206cL };
        DecompInterface d = new DecompInterface(); d.openProgram(currentProgram);
        for (long address : addresses) {
            Function f = getFunctionAt(toAddr(address));
            if (f == null) continue;
            println("FUNCTION " + f.getEntryPoint());
            DecompileResults r = d.decompileFunction(f, 60, monitor);
            if (r.decompileCompleted()) println(r.getDecompiledFunction().getC());
        }
        d.dispose();
    }
}
