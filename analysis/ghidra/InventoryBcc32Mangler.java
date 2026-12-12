// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class InventoryBcc32Mangler extends GhidraScript {
  public void run() throws Exception {
    for (Function f : currentProgram.getFunctionManager().getFunctions(toAddr(0x00471000L), true)) {
      long a = f.getEntryPoint().getOffset();
      if (a > 0x00472300L) break;
      println(f.getEntryPoint()+" "+f.getName()+" size="+f.getBody().getNumAddresses()+" sig="+f.getSignature());
    }
  }
}
