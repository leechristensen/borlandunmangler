// Run from the repository root to export per-function TDUMP evidence.
// @category BorlandUnmangler

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

public class ExportDemanglerEvidence extends GhidraScript {
    private static final long[] ENTRIES = {
        0x00416aecL, 0x00416bacL, 0x00416c0cL, 0x00416c60L,
        0x00416eccL, 0x00416ecfL, 0x00416ef4L, 0x00417050L,
        0x004170ccL, 0x00417a78L, 0x00417ce8L, 0x00417d04L
    };
    private static final Path OUTPUT = Path.of("evidence", "functions");

    @Override
    public void run() throws Exception {
        Files.createDirectories(OUTPUT);
        var fm = currentProgram.getFunctionManager();
        var listing = currentProgram.getListing();
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try {
            for (long entry : ENTRIES) {
                monitor.checkCancelled();
                Function function = fm.getFunctionAt(toAddr(entry));
                if (function == null) throw new IllegalStateException("missing function " + Long.toHexString(entry));
                JsonObject root = new JsonObject();
                root.addProperty("binary", "reference/tdump/tdump.exe");
                root.addProperty("md5", currentProgram.getExecutableMD5());
                root.addProperty("sha256", "df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35");
                root.addProperty("image_base", currentProgram.getImageBase().toString());
                root.addProperty("address", function.getEntryPoint().toString());
                root.addProperty("rva", function.getEntryPoint().subtract(currentProgram.getImageBase()));
                root.addProperty("ghidra_name", function.getName());
                root.addProperty("signature", function.getSignature().getPrototypeString());

                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                StringBuilder disassembly = new StringBuilder();
                JsonArray dataReferences = new JsonArray();
                var instructions = listing.getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    byte[] bytes = instruction.getBytes();
                    digest.update(bytes);
                    disassembly.append(instruction.getAddress()).append("  ")
                        .append(HexFormat.of().formatHex(bytes)).append("  ")
                        .append(instruction).append('\n');
                    for (Reference ref : instruction.getReferencesFrom()) {
                        Data target = listing.getDefinedDataAt(ref.getToAddress());
                        if (target == null) continue;
                        JsonObject item = new JsonObject();
                        item.addProperty("from", ref.getFromAddress().toString());
                        item.addProperty("to", ref.getToAddress().toString());
                        item.addProperty("type", target.getDataType().getDisplayName());
                        Object value = target.getValue();
                        if (value != null) item.addProperty("value", value.toString());
                        dataReferences.add(item);
                    }
                }
                root.addProperty("instruction_sha256", HexFormat.of().formatHex(digest.digest()));
                root.addProperty("disassembly", disassembly.toString());
                root.add("data_references", dataReferences);

                JsonArray callers = new JsonArray();
                for (Function caller : function.getCallingFunctions(monitor)) {
                    JsonObject item = new JsonObject();
                    item.addProperty("address", caller.getEntryPoint().toString());
                    item.addProperty("name", caller.getName());
                    callers.add(item);
                }
                root.add("callers", callers);
                JsonArray callees = new JsonArray();
                for (Function callee : function.getCalledFunctions(monitor)) {
                    JsonObject item = new JsonObject();
                    item.addProperty("address", callee.getEntryPoint().toString());
                    item.addProperty("name", callee.getName());
                    callees.add(item);
                }
                root.add("callees", callees);

                DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
                root.addProperty("decompile_completed", result.decompileCompleted());
                root.addProperty("decompiler_message", result.getErrorMessage());
                if (result.decompileCompleted()) {
                    root.addProperty("decompilation", result.getDecompiledFunction().getC());
                }
                String json = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root) + "\n";
                Path path = OUTPUT.resolve(function.getEntryPoint() + ".json");
                Files.writeString(path, json, StandardCharsets.UTF_8);
                println("EXPORTED\t" + path);
            }
        } finally {
            decompiler.dispose();
        }
    }
}
