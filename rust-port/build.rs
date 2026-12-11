// SPDX-License-Identifier: AGPL-3.0-or-later

use protox::{Compiler, prost::Message};
use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from("../packages/schema/proto");
    let preferences = root.join("fluxer/user/preferences/v1");
    for file in ["preferences.proto", "accessibility.proto", "pickers.proto"] {
        println!(
            "cargo:rerun-if-changed={}",
            preferences.join(file).display()
        );
    }
    let descriptors = Compiler::new([root])?
        .include_imports(true)
        .open_file(preferences.join("preferences.proto"))?
        .file_descriptor_set();
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo output directory is missing")?);
    fs::write(
        output.join("synced_preferences.bin"),
        descriptors.encode_to_vec(),
    )?;
    Ok(())
}
