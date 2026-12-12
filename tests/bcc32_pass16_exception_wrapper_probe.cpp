// BCC32 5.2 exception-backend producer probe. Cleaned Ghidra proves the
// compiler passes g_currentFunctionSymbol through the structured TL/ECT/CH/DC
// prefixes while compiling this try/catch shape.
int pass16_exception_wrapper_probe(int selector) {
    try {
        if (selector) throw selector;
    } catch (int value) {
        return value;
    } catch (...) {
        return -1;
    }
    return 0;
}
