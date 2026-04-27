//! Evasion module (restructured from stealth/)
//!
//! AMSI bypass, ETW patching, sleep obfuscation, behavioral camouflage,
//! and signature evasion techniques.

pub mod amsi_bypass;
pub mod etw_patcher;
pub mod sleep_obfuscator;
pub mod behavioral_camouflage;
pub mod signature_evasion;
pub mod av_evasion;
pub mod evasion_controller;
