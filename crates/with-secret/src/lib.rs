// SPDX-License-Identifier: MIT OR Apache-2.0
//! `with-secret` - WITH-SECRET-DESIGN.md. ⚠️ Stops ACCIDENTAL exposure only (§3).

pub mod allow;
pub mod audit;
pub mod consent;
pub mod dpapi;
pub mod dumpcheck;
pub mod hello;
pub mod hidden;
pub mod identity;
pub mod mask;
pub mod platform;
pub mod run;
pub mod suspect;
pub mod vault;
pub mod vault_ops;
