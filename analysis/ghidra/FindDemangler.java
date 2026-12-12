// Finds demangler-related strings and their referencing functions without prior annotations.
// @category BorlandUnmangler

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.util.Locale;

public class FindDemangler extends GhidraScript {
    @Override
    public void run() throws Exception {
        var listing = currentProgram.getListing();
        var refs = currentProgram.getReferenceManager();
        var functions = currentProgram.getFunctionManager();
        var data = listing.getDefinedData(true);
        while (data.hasNext() && !monitor.isCancelled()) {
            Data item = data.next();
            Object value = item.getValue();
            if (!(value instanceof String text)) continue;
            String lower = text.toLowerCase(Locale.ROOT);
            if (!(lower.contains("mangl") || lower.contains("operator ") ||
                  lower.contains("__cdecl") || lower.contains("$vc1") ||
                  lower.contains("__tpdsc"))) continue;
            println("STRING\t" + item.getAddress() + "\t" + text.replace("\n", "\\n"));
            for (Reference ref : refs.getReferencesTo(item.getAddress())) {
                Function function = functions.getFunctionContaining(ref.getFromAddress());
                println("REF\t" + ref.getFromAddress() + "\t" +
                    (function == null ? "-" : function.getEntryPoint() + "\t" + function.getName()));
            }
        }
    }
}
