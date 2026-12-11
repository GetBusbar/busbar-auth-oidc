// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Subject SHA-256 verification for the OIDF conformance gate.

/// Verify `actual` matches the 64-lowercase-hex digest in `named` (fail-closed if unset or malformed).
pub(crate) fn held_to_named(var: &str, named: Option<&str>, actual: &str) -> Result<(), String> {
    let named = named.unwrap_or("");
    let well_formed = named.len() == 64
        && named
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !well_formed {
        return Err(format!(
            "{var} is unset or not 64 lowercase hex digits: the gate names the subject it judges"
        ));
    }
    if named != actual {
        return Err(format!(
            "{var}: the file's sha256 is {actual}, not the {named} the gate named"
        ));
    }
    Ok(())
}
