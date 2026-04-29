//! Stealth and Evasion Module
//! 
//! This module contains all anti-detection and evasion features for Windows:
//! 
//! ## Core Evasion
//! - `av_evasion` - Antivirus evasion techniques
//! - `signature_evasion` - Signature-based detection bypass
//! - `behavioral_camouflage` - Behavioral analysis evasion
//! - `evasion_controller` - Master evasion orchestrator
//! 
//! ## Detection Bypass
//! - `amsi_bypass` - AMSI (Antimalware Scan Interface) bypass
//! - `anti_vm` - Virtual machine detection
//! - `edr_checker` - EDR/AV product detection
//! 
//! ## Advanced Syscalls (EDR-Resistant)
//! - `syscalls` - Direct syscalls with SSN resolution
//! - `indirect_syscall` - Indirect syscalls via ntdll jump
//! - `etw_patcher` - ETW telemetry patching (blind EDR)
//! 
//! ## Stealth Execution
//! - `sleep_obfuscator` - Ekko sleep with memory encryption
//! - `self_deletion` - Self-delete after execution
//! 
//! ## Process Injection
//! - `process_injector` - Classic injection techniques
//! - `pool_party` - Thread pool injection (advanced)

// 
// CORE EVASION MODULES
// 
pub mod av_evasion;
pub mod signature_evasion;
pub mod behavioral_camouflage;
pub mod evasion_controller;

// 
// DETECTION BYPASS MODULES  
// 
pub mod amsi_bypass;
pub mod anti_vm;
pub mod edr_checker;
pub mod sandbox_check;

// 
// SYSCALL MODULES (EDR-Resistant)
// 
pub mod syscalls;
pub mod indirect_syscall;
pub mod etw_patcher;

// 
// STEALTH EXECUTION
// 
pub mod sleep_obfuscator;
pub mod self_deletion;
pub mod ppid_spoofer;

// ═════════════════════════════════════════
// PROCESS INJECTION
// ═════════════════════════════════════════
pub mod process_injector;
pub mod pool_party;

// ═════════════════════════════════════════
// ADVANCED HARDENING 
// ═════════════════════════════════════════
pub mod header_stomper;  // PE header stomping — defeats YARA/PE-sieve memory scans
pub mod watchdog;        // Self-healing agent watchdog — crash recovery + XOR rotation

// 
// RE-EXPORTS FOR CONVENIENCE
// 

// ETW Patching
pub use etw_patcher::EtwPatchStatus;

// Sleep Obfuscation

// Self Deletion
pub use self_deletion::{delete_self, DeletionMethod, DeletionResult};

// Process Injection

// Indirect Syscalls

// PPID Spoofing

// Sandbox Detection
