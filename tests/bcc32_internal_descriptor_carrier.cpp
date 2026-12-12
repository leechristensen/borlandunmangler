// Natural BCC32 5.2 carrier for controlled internal descriptor-token proofs.
// WineDbg changes only the current scratch type/prefix at the recovered
// mangleEncodeTypedDescriptor entry and reads BCC32's own output buffer.

void force_one_descriptor(int value) {
    try {
        throw value;
    } catch (int) {
    }
}
