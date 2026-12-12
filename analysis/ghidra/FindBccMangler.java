// Finds functions containing both Borland decorated-name delimiters '@' and '$'.
// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;

public class FindBccMangler extends GhidraScript {
    public void run() throws Exception {
        FunctionIterator fs = currentProgram.getFunctionManager().getFunctions(true);
        while (fs.hasNext()) {
            Function f = fs.next(); boolean at = false, dollar = false;
            StringBuilder hits = new StringBuilder();
            InstructionIterator is = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (is.hasNext()) {
                Instruction i = is.next();
                for (int op=0; op<i.getNumOperands(); op++) for (Object o:i.getOpObjects(op)) {
                    if (o instanceof Scalar) {
                        long v=((Scalar)o).getUnsignedValue();
                        if (v==0x40) { at=true; hits.append("  ").append(i).append("\n"); }
                        if (v==0x24) { dollar=true; hits.append("  ").append(i).append("\n"); }
                    }
                }
            }
            if (at && dollar) println("CANDIDATE "+f.getEntryPoint()+"\n"+hits);
        }
    }
}
