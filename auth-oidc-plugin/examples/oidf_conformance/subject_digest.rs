// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The subject the conformance gate names: each file is held to the sha256 the gate exports beside it.

/// Whether a file whose sha256 is `actual` is the one the gate named in `var` (`named`, its value when set).
///
/// The named digest must be 64 lowercase hex digits before anything is compared: an unset, empty or malformed
/// name is refused on its own, so one bad name can never let the other file vouch for the run.
///
/// # Errors
/// The refusal, naming `var` (never the file's bytes).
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
