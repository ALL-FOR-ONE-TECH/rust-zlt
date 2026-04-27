//! Unified Syscall Engine (merged from stealth/ + native/)
//!
//! All syscall-related code in one place:
//! - Direct syscall Rust wrappers
//! - Indirect syscall engine (gadget-based)

pub mod direct;
pub mod indirect;
