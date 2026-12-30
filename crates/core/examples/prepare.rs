//! Prints the profile Culvert would save for a file. Used by the integration tests.

use culvert_core::profile::prepare;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: prepare FILE")?;
    print!(
        "{}",
        prepare(&std::fs::read_to_string(path)?, &|_| None)?.text
    );
    Ok(())
}
