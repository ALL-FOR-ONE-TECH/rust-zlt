# ZTL Persistence Refactor - AV-Friendly Approach

## Overview

This document describes the refactoring of ZTL's persistence mechanisms to avoid antivirus quarantine issues. The new implementation follows security best practices by using only persistence methods that behave like normal desktop software.

## Problem Statement

The original ZTL implementation was experiencing "Access is denied" errors and AV quarantine issues due to the use of suspicious persistence methods that are commonly flagged by antivirus systems.

## Solution: AV-Friendly Persistence

### What We Now Use ✅

1. **Registry Run Keys** (`HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
   - Standard user-level autostart mechanism
   - Used by legitimate desktop applications
   - No admin privileges required
   - Low AV detection risk

2. **Startup Folder Shortcuts** (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
   - Windows shell integration
   - Behaves like normal software shortcuts
   - User-level persistence only
   - Familiar to users and AV systems

### What We Removed ❌

1. **WMI Event Consumers**
   - High AV detection risk
   - Often used by malware
   - Complex implementation
   - Requires elevated privileges

2. **Windows Services**
   - Requires admin privileges or signed installer
   - High visibility to security tools
   - System-level persistence (suspicious)
   - Complex installation/removal

3. **Task Scheduler (Elevated)**
   - Can be suspicious when used with high privileges
   - Complex configuration
   - Often monitored by security tools

### Optional: Task Scheduler (Limited) 🔄

- **Per-user Task Scheduler with TASK_RUNLEVEL_LIMITED** can be used if you need:
  - Delayed execution
  - Conditional triggers
  - More sophisticated scheduling

This is still relatively safe but adds complexity, so it's not included in the base implementation.

## Implementation Details

### New Autostart Module (`src/autostart.rs`)

The new implementation provides:

```rust
pub struct AutostartManager {
    exe_path: PathBuf,
    app_name: String,
}

impl AutostartManager {
    // Registry Run key management
    pub fn install_registry_run(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn remove_registry_run(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn is_registry_run_installed(&self) -> bool
    
    // Startup folder management
    pub fn install_startup_folder(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn remove_startup_folder(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn is_startup_folder_installed(&self) -> bool
    
    // Combined operations
    pub fn install_all(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn remove_all(&self) -> Result<(), Box<dyn std::error::Error>>
    pub fn get_status(&self) -> PersistenceStatus
}
```

### Key Features

1. **Dual Persistence**: Uses both Registry Run and Startup Folder for redundancy
2. **Error Handling**: Graceful fallback if one method fails
3. **Status Monitoring**: Real-time status checking for all persistence methods
4. **Clean Removal**: Complete cleanup functionality
5. **Cross-Platform Ready**: Windows implementation with Unix compatibility maintained

### Security Benefits

1. **Reduced AV Detection**: Uses only standard Windows persistence mechanisms
2. **User-Level Only**: No system-level modifications required
3. **Transparent Operation**: Behaves like normal desktop software
4. **Easy Cleanup**: Simple removal process for forensic cleanliness

## Migration from Old Implementation

### Removed Modules

- `service_installer.rs` - Windows Service persistence (removed)
- `stealth_autostart.rs` - WMI Event Consumer persistence (removed)  
- `persistence_status.rs` - Merged into new autostart module

### Updated Files

1. **`src/main.rs`**
   - Removed references to non-existent modules
   - Simplified autostart initialization
   - Cleaner error handling

2. **`src/autostart.rs`** (new)
   - Complete rewrite with AV-friendly methods
   - Comprehensive error handling and status reporting
   - Dual persistence strategy

## Usage Examples

### Basic Usage

```rust
use crate::autostart::AutostartManager;

// Initialize and install persistence
let manager = AutostartManager::new()?;
manager.install_all()?;

// Check status
let status = manager.get_status();
println!("Persistence status: {}", status.to_string());

// Clean removal
manager.remove_all()?;
```

### Status Checking

```rust
let manager = AutostartManager::new()?;
let status = manager.get_status();

if status.is_any_active() {
    println!("Persistence is active: {}", status.to_string());
} else {
    println!("No persistence methods are active");
}
```

## Testing

### Manual Testing

Use the test module to verify functionality:

```rust
// In src/test_autostart.rs
pub fn test_autostart_functionality()
```

### Automated Testing

```bash
cargo test autostart
```

## Deployment Considerations

### For Red Team Operations

1. **Stealth**: The new implementation is much less likely to trigger AV alerts
2. **Persistence**: Dual methods provide redundancy
3. **Cleanup**: Easy removal for operational security

### For Blue Team Detection

1. **Registry Monitoring**: Monitor `HKCU\...\Run` key changes
2. **File System**: Monitor Startup folder for new .lnk files
3. **Process Monitoring**: Look for PowerShell execution (shortcut creation)

## Performance Impact

- **Minimal CPU Usage**: Simple registry and file operations
- **Low Memory Footprint**: No background services or complex monitoring
- **Fast Execution**: Registry operations are very fast
- **No Network Activity**: All operations are local

## Future Enhancements

1. **Task Scheduler Integration**: Add limited task scheduler support if needed
2. **Registry Cleanup**: Enhanced registry cleaning for forensic purposes
3. **Stealth Timing**: Randomized installation timing
4. **Multiple Locations**: Additional registry locations for redundancy

## Conclusion

This refactor significantly improves ZTL's stealth profile by:

1. ✅ Eliminating high-risk persistence methods
2. ✅ Using only standard Windows mechanisms  
3. ✅ Maintaining full functionality
4. ✅ Improving reliability and maintainability
5. ✅ Reducing antivirus detection risk

The new implementation behaves like normal desktop software, making it much less likely to trigger security alerts while maintaining robust persistence capabilities.
