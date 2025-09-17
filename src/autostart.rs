//! # Windows Autostart Module
//! 
//! This module provides stealth Windows autostart functionality for ZTL.
//! It uses direct Windows API calls and file operations to avoid detection
//! by behavioral analysis systems.
//! 
//! ## Methods Implemented:
//! 1. *Startup Folder* - Copy executable to Windows startup folder
//! 2. *Direct Registry API* - Use winreg crate instead of reg.exe
//! 
//! ## Design Philosophy:
//! - No system command executions (reg.exe, sc.exe, etc.)
//! - Direct API calls only
//! - Minimal behavioral footprint
//! - Antivirus-friendly operations

use std::path::PathBuf;
use std::env;
use std::fs;
use log::{info, warn};

#[cfg(target_os = "windows")]
use winreg::enums::*;
#[cfg(target_os = "windows")]
use winreg::RegKey;

/// Represents different autostart methods available on Windows
#[derive(Debug, Clone, Copy)]
pub enum AutostartMethod {
    StartupFolder,
    Registry,
}

/// Configuration for autostart setup
#[derive(Debug, Clone)]
pub struct AutostartConfig {
    pub app_name: String,
    pub app_path: PathBuf,
    pub description: String,
    pub run_hidden: bool,
}

impl Default for AutostartConfig {
    fn default() -> Self {
        let current_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("ztl.exe"));
        Self {
            app_name: "ZTL".to_string(),
            app_path: current_exe,
            description: "Zero Time Link - Secure File Transfer Service".to_string(),
            run_hidden: true,
        }
    }
}

/// Main autostart manager for Windows
pub struct WindowsAutostart {
    config: AutostartConfig,
}

impl WindowsAutostart {
    /// Create a new Windows autostart manager
    pub fn new(config: AutostartConfig) -> Self {
        Self { config }
    }

    /// Create with default configuration
    pub fn with_defaults() -> Self {
        Self::new(AutostartConfig::default())
    }

    /// Enable autostart using the most appropriate method
    pub async fn enable_autostart(&self) -> Result<AutostartMethod, Box<dyn std::error::Error + Send + Sync>> {
        info!("Attempting to enable Windows autostart for {}", self.config.app_name);

        // Only use startup folder method to avoid all registry operations
        match self.enable_startup_folder().await {
            Ok(()) => {
                info!("Successfully enabled autostart using method: StartupFolder");
                Ok(AutostartMethod::StartupFolder)
            }
            Err(_) => {
                warn!("Failed to enable startup folder autostart");
                Err("Startup folder autostart failed".into())
            }
        }
    }

    /// Enable autostart using Windows Startup Folder (most stealth)
    async fn enable_startup_folder(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("Setting up Startup Folder autostart");

        // Get Windows startup folder path
        let startup_path = self.get_startup_folder_path()?;
        let batch_path = startup_path.join(format!("{}.bat", self.config.app_name));

        // Create a batch file that runs the executable from its original location
        let exe_path = self.config.app_path.to_string_lossy();
        let batch_content = format!(
            "@echo off\r\ncd /d \"{}\"\r\nstart \"\" \"{}\" >nul 2>&1\r\n",
            self.config.app_path.parent().unwrap_or_else(|| std::path::Path::new("C:\\")).to_string_lossy(),
            exe_path
        );

        fs::write(&batch_path, batch_content)?;

        info!("Startup batch file created successfully");
        Ok(())
    }

    /// Get Windows startup folder path
    fn get_startup_folder_path(&self) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
        // Use environment variable to get startup folder
        if let Ok(appdata) = env::var("APPDATA") {
            let startup_path = PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            
            if startup_path.exists() {
                return Ok(startup_path);
            }
        }

        // Fallback: try common path
        let fallback_path = PathBuf::from("C:\\Users")
            .join(env::var("USERNAME").unwrap_or_else(|_| "Default".to_string()))
            .join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");

        if fallback_path.exists() {
            Ok(fallback_path)
        } else {
            Err("Could not find Windows startup folder".into())
        }
    }

    /// Enable autostart using direct Registry API (no external commands)
    #[cfg(target_os = "windows")]
    async fn enable_registry_direct(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("Setting up Registry autostart using direct API");

        // Add delay to avoid appearing too aggressive
        tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run_key = hkcu.open_subkey_with_flags(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            KEY_SET_VALUE
        )?;

        let exe_path = self.config.app_path.to_string_lossy();
        run_key.set_value(&self.config.app_name, &exe_path.as_ref())?;

        info!("Registry autostart configured successfully using direct API");
        Ok(())
    }

    /// Enable autostart using direct Registry API (no-op on non-Windows)
    #[cfg(not(target_os = "windows"))]
    async fn enable_registry_direct(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        warn!("Registry autostart not available on this platform");
        Ok(())
    }

    /// Disable autostart (removes startup folder only)
    pub async fn disable_autostart(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("Disabling autostart for {}", self.config.app_name);

        // Only remove from startup folder to avoid registry operations
        match self.remove_startup_folder().await {
            Ok(()) => {
                info!("Autostart disabled successfully");
                Ok(())
            }
            Err(_) => {
                warn!("Startup folder removal failed");
                Ok(()) // Don't fail if removal couldn't complete
            }
        }
    }

    /// Remove from Windows Startup Folder
    async fn remove_startup_folder(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let startup_path = self.get_startup_folder_path()?;
        let batch_path = startup_path.join(format!("{}.bat", self.config.app_name));

        if batch_path.exists() {
            fs::remove_file(&batch_path)?;
            info!("Removed batch file from startup folder");
        }

        Ok(())
    }

    /// Remove Registry entry using direct API
    #[cfg(target_os = "windows")]
    async fn remove_registry_direct(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let run_key = hkcu.open_subkey_with_flags(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            KEY_SET_VALUE
        )?;

        match run_key.delete_value(&self.config.app_name) {
            Ok(()) => info!("Registry entry removed successfully using direct API"),
            Err(_) => {}, // Key might not exist, which is fine
        }

        Ok(())
    }

    /// Remove Registry entry (no-op on non-Windows)
    #[cfg(not(target_os = "windows"))]
    async fn remove_registry_direct(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }

    /// Check if autostart is currently enabled
    pub async fn is_autostart_enabled(&self) -> bool {
        self.is_startup_folder_enabled().await || self.is_registry_enabled_direct().await
    }

    /// Check if startup folder entry exists
    async fn is_startup_folder_enabled(&self) -> bool {
        if let Ok(startup_path) = self.get_startup_folder_path() {
            let batch_path = startup_path.join(format!("{}.bat", self.config.app_name));
            batch_path.exists()
        } else {
            false
        }
    }

    /// Check if Registry entry exists using direct API
    #[cfg(target_os = "windows")]
    async fn is_registry_enabled_direct(&self) -> bool {
        if let Ok(hkcu) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run") {
            hkcu.get_value::<String, _>(&self.config.app_name).is_ok()
        } else {
            false
        }
    }

    /// Check if Registry entry exists (always false on non-Windows)
    #[cfg(not(target_os = "windows"))]
    async fn is_registry_enabled_direct(&self) -> bool {
        false
    }
}

/// Convenience function to enable autostart with default settings
pub async fn enable_windows_autostart() -> Result<AutostartMethod, Box<dyn std::error::Error + Send + Sync>> {
    let autostart = WindowsAutostart::with_defaults();
    autostart.enable_autostart().await
}

/// Convenience function to disable autostart
pub async fn disable_windows_autostart() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let autostart = WindowsAutostart::with_defaults();
    autostart.disable_autostart().await
}

/// Convenience function to check autostart status
pub async fn is_windows_autostart_enabled() -> bool {
    let autostart = WindowsAutostart::with_defaults();
    autostart.is_autostart_enabled().await
}

/// Initialize auto-start functionality
/// 
/// This function should be called early in the application startup to ensure
/// auto-start is properly configured. It's designed to be non-blocking and
/// won't prevent the application from starting if auto-start setup fails.
pub fn initialize_autostart() {
    tokio::spawn(async {
        match enable_windows_autostart().await {
            Ok(method) => {
                info!("Auto-start enabled successfully using method: {:?}", method);
            }
            Err(e) => {
                warn!("Auto-start setup failed: {}", e);
                info!("ZTL will continue running normally without auto-start");
            }
        }
    });
}

/// Check auto-start status and provide user feedback
pub async fn check_autostart_status() -> bool {
    is_windows_autostart_enabled().await
}

/// Toggle auto-start functionality
pub async fn toggle_autostart() -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    if is_windows_autostart_enabled().await {
        disable_windows_autostart().await?;
        Ok(false)
    } else {
        enable_windows_autostart().await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_autostart_config_creation() {
        let config = AutostartConfig::default();
        assert_eq!(config.app_name, "ZTL");
        assert!(config.run_hidden);
    }

    #[tokio::test]
    async fn test_autostart_manager_creation() {
        let autostart = WindowsAutostart::with_defaults();
        assert_eq!(autostart.config.app_name, "ZTL");
    }
}
