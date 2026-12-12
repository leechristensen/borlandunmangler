// Applies independently verified semantic names to the fresh analysis.
// @category BorlandUnmangler

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;

public class AnnotateDemangler extends GhidraScript {
    private void annotate(long address, String name, String proof) throws Exception {
        var function = getFunctionAt(toAddr(address));
        if (function == null) throw new IllegalStateException("missing function at " + Long.toHexString(address));
        function.setName(name, SourceType.USER_DEFINED);
        function.setComment(proof);
    }

    @Override
    public void run() throws Exception {
        annotate(0x00416aecL, "formatVirtualCallThunk", "Formats $vc1 encoded virtual-call thunk components as __vc1$thunk__[...].");
        annotate(0x00416bacL, "formatTypedDescriptor", "Formats __tpdsc__[ followed by a recursively decoded Borland type.");
        annotate(0x00416c0cL, "decodeOperatorToken", "Looks up an exact encoded operator token in the table at 0x004342ac.");
        annotate(0x00416c60L, "appendDemangledScope", "Decodes @ scopes and %...% template arguments.");
        annotate(0x00416eccL, "skipQualifiedNameThunk", "Entry thunk into skipQualifiedName.");
        annotate(0x00416ecfL, "skipQualifiedName", "Skips a q-encoded qualified-name payload to its delimiter.");
        annotate(0x00416ef4L, "skipDemangleEscape", "Bounds-checks and skips a nested %...% template/type escape.");
        annotate(0x00417050L, "readLengthPrefixedName", "Reads and isolates a decimal-length-prefixed qualified name.");
        annotate(0x004170ccL, "appendDemangledType", "Recursively decodes the Borland type grammar.");
        annotate(0x00417a78L, "appendDemangledArgumentList", "Decodes arguments, ellipsis, and prior-type back-references.");
        annotate(0x00417ce8L, "findStringEnd", "Returns the NUL terminator used in special-name reconstruction.");
        annotate(0x00417d04L, "demangleBorlandSymbol", "Top-level Borland decorated-name classifier and renderer.");
        createLabel(toAddr(0x00434294L), "g_flatMemoryModel", true);
        createLabel(toAddr(0x004342acL), "g_operatorTokenTable", true);
    }
}
