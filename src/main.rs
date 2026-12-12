use std::env;
use std::io::{self, BufRead};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut json = false;
    let mut ast_json = false;
    let mut ilink_map = false;
    let mut symbols = Vec::new();
    let arguments = env::args().skip(1);
    for argument in arguments {
        if argument == "--json" {
            json = true;
        } else if argument == "--ast-json" {
            ast_json = true;
        } else if argument == "--ilink-map" {
            ilink_map = true;
        } else if argument == "-h" || argument == "--help" {
            println!(
                "Usage: borlandunmangler [--json | --ast-json] [--ilink-map] [SYMBOL ...]\n\nWith no SYMBOL, reads one symbol per line from standard input.\n--json emits schema-versioned structured output.\n--ast-json preserves the former bare-AST JSON contract.\n--ilink-map spells names as ilink32's MAP file does; --json then adds ilink_map_rendered."
            );
            return ExitCode::SUCCESS;
        } else if argument.starts_with('-') {
            eprintln!("borlandunmangler: unknown option: {argument}");
            return ExitCode::FAILURE;
        } else {
            symbols.push(argument);
        }
    }
    if json && ast_json {
        eprintln!("borlandunmangler: --json and --ast-json are mutually exclusive");
        return ExitCode::FAILURE;
    }
    if symbols.is_empty() {
        for line in io::stdin().lock().lines() {
            match line {
                Ok(line) => symbols.push(line),
                Err(error) => {
                    eprintln!("borlandunmangler: failed to read stdin: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    let mut failed = false;
    for symbol in symbols {
        match borlandunmangler::parse(&symbol) {
            Ok(parsed) if json => {
                let mut output = borlandunmangler::structured_output(&parsed);
                if ilink_map {
                    match borlandunmangler::render_ilink_map(&symbol) {
                        Ok(text) => output.ilink_map_rendered = Some(text),
                        Err(error) => {
                            eprintln!("borlandunmangler: {symbol:?}: ilink map reading: {error}");
                            failed = true;
                            continue;
                        }
                    }
                }
                match serde_json::to_string(&output) {
                    Ok(encoded) => println!("{encoded}"),
                    Err(error) => {
                        eprintln!("borlandunmangler: JSON serialization failed: {error}");
                        failed = true;
                    }
                }
            }
            Ok(parsed) if ast_json => match serde_json::to_string(&parsed) {
                Ok(encoded) => println!("{encoded}"),
                Err(error) => {
                    eprintln!("borlandunmangler: JSON serialization failed: {error}");
                    failed = true;
                }
            },
            Ok(_) if ilink_map => match borlandunmangler::render_ilink_map(&symbol) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("borlandunmangler: {symbol:?}: ilink map reading: {error}");
                    failed = true;
                }
            },
            Ok(parsed) => println!("{parsed}"),
            Err(error) => {
                eprintln!("borlandunmangler: {symbol:?}: {error}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
