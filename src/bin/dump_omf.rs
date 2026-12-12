use std::env;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: dump_omf FILE.obj|FILE.lib")?;
    let symbols = borlandunmangler::extract_omf_symbols(&std::fs::read(path)?)?;
    for symbol in symbols {
        println!(
            "{}\t{}\t{}",
            symbol.record_type, symbol.record_offset, symbol.name
        );
    }
    Ok(())
}
