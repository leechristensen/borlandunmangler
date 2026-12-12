// Exports the null-terminated encoded-token/operator-name table used by 0x00416c0c.
// @category BorlandUnmangler

import ghidra.app.script.GhidraScript;
import java.util.LinkedHashMap;
import java.util.Map;

public class ExportOperatorTable extends GhidraScript {
    private String cString(long pointer) throws Exception {
        var address = toAddr(pointer);
        StringBuilder value = new StringBuilder();
        while (true) {
            byte b = getByte(address);
            if (b == 0) return value.toString();
            value.append((char)(b & 0xff));
            address = address.add(1);
        }
    }

    @Override
    public void run() throws Exception {
        var cursor = toAddr(0x004342acL);
        Map<String, String> table = new LinkedHashMap<>();
        while (true) {
            long encodedPointer = Integer.toUnsignedLong(getInt(cursor));
            long decodedPointer = Integer.toUnsignedLong(getInt(cursor.add(4)));
            if (encodedPointer == 0) break;
            table.put(cString(encodedPointer), cString(decodedPointer));
            cursor = cursor.add(8);
        }
        for (var entry : table.entrySet()) {
            println(entry.getKey() + "\t" + entry.getValue());
        }
    }
}
