// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

/** Fails unless the checked-in TDUMP database contains the audited binary and labels. */
public class VerifyTdumpDatabase extends GhidraScript {
    private static final String EXPECTED_SHA256 =
        "df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35";

    private void requireFunction(long address, String expectedName) {
        Function function = getFunctionAt(toAddr(address));
        if (function == null) {
            throw new AssertionError("missing function at " + toAddr(address));
        }
        if (!expectedName.equals(function.getName())) {
            throw new AssertionError(String.format(
                "function %08x is %s, expected %s",
                address, function.getName(), expectedName));
        }
        println(String.format("verified %08x %s (%d bytes)",
            address, expectedName, function.getBody().getNumAddresses()));
    }

    @Override
    public void run() throws Exception {
        String actualHash = currentProgram.getExecutableSHA256();
        if (!EXPECTED_SHA256.equals(actualHash)) {
            throw new AssertionError(
                "TDUMP SHA-256 mismatch: " + actualHash + " != " + EXPECTED_SHA256);
        }
        if (currentProgram.getFunctionManager().getFunctionCount() != 632) {
            throw new AssertionError("expected exactly 632 analyzed functions");
        }

        requireFunction(0x00416c0cL, "decodeOperatorToken");
        requireFunction(0x004170ccL, "appendDemangledType");
        requireFunction(0x00417a78L, "appendDemangledArgumentList");
        requireFunction(0x00417d04L, "demangleBorlandSymbol");
        println("verified TDUMP database sha256=" + actualHash);
    }
}
