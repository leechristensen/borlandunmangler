// Inventories functions in the code region reached by the demangler entry point.
// @category BorlandUnmangler

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.util.LinkedHashSet;
import java.util.Set;

public class InventoryDemangler extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address start = toAddr(0x00416000L);
        Address end = toAddr(0x00418800L);
        var fm = currentProgram.getFunctionManager();
        var it = fm.getFunctions(start, true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.getEntryPoint().compareTo(end) >= 0) break;
            Set<String> callees = new LinkedHashSet<>();
            for (Function callee : f.getCalledFunctions(monitor)) {
                callees.add(callee.getEntryPoint().toString());
            }
            println("FUNC\t" + f.getEntryPoint() + "\t" + f.getName() + "\t" +
                f.getBody().getNumAddresses() + "\t" + String.join(",", callees));
        }
    }
}
