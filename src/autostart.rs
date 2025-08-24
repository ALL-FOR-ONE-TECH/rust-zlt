//! ZTL's Auto-Magic Startup System - Set It and Forget It!
//! 
//! This module is ZTL's way of making sure you never have to manually start the server again.
//! It's like having a personal assistant who automatically starts ZTL whenever you log into
//! your computer. No terminal commands, no clicking - it just works!
//! 
//! ## Why Auto-Start Matters
//! 
//! Imagine you restart your computer and forget to start ZTL. Hours later, you try to access
//! your files remotely and... nothing works! That's where auto-start saves the day. Once
//! configured, ZTL will automatically:
//! 
//! * Start when you log in to your computer
//! * Restart if it crashes (resilience built-in)
//! * Work seamlessly in the background
//! * Respect your operating system's native service management
//! 
//! ## Cross-Platform Magic
//! 
//! Different operating systems have different ways of handling auto-start, but we handle
//! all the complexity for you:
//! 
//! ### 🐧 Linux Auto-Start
//! * **XDG Autostart**: Creates a `.desktop` file that your desktop environment understands
//! * **Systemd User Service**: For advanced users who want service-level management
//! * Both methods ensure ZTL starts when you log in and restarts if it fails
//! 
//! ### 🍎 macOS Auto-Start  
//! * **LaunchAgent**: Uses macOS's native service management system
//! * Integrates with your user session (no root/admin required)
//! * Automatically logs output for debugging
//! * Works with macOS's sophisticated process management
//! 
//! ## The Installation Process
//! 
//! When you run `--install-autostart`, here's what happens behind the scenes:
//! 
//! 1. **Binary Copy**: We copy the current ZTL executable to `~/.local/bin/ztl`
//! 2. **Service Creation**: We create the appropriate service files for your OS
//! 3. **Service Registration**: We register and start the service with your system
//! 4. **Immediate Start**: ZTL starts running right away (no reboot needed!)
//! 
//! ## The Uninstall Process
//! 
//! Need to remove auto-start? `--uninstall-autostart` cleans up everything:
//! 
//! 1. **Stop Services**: Gracefully stops any running ZTL instances
//! 2. **Remove Service Files**: Deletes all auto-start configuration files
//! 3. **Clean Binary**: Removes the installed ZTL binary
//! 4. **System Refresh**: Updates service registries to reflect the changes
//! 
//! It's designed to be completely reversible - like it was never there!

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use log::{info, warn, error};

fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home);
    }
    PathBuf::from("/")
}

fn remove_file_if_exists(path: &PathBuf) {
    match fs::remove_file(path) {
        Ok(_) => info!("Removed file: {}", path.display()),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                warn!("Failed to remove {}: {}", path.display(), e);
            }
        }
    }
}

fn run_command_with_retry(cmd: &str, args: &[&str], max_retries: u32) -> bool {
    for attempt in 1..=max_retries {
        match Command::new(cmd).args(args).status() {
            Ok(status) if status.success() => {
                info!("Command '{}' succeeded on attempt {}", cmd, attempt);
                return true;
            }
            Ok(status) => {
                warn!("Command '{}' failed with exit code {:?} on attempt {}", cmd, status.code(), attempt);
            }
            Err(e) => {
                warn!("Failed to execute '{}' on attempt {}: {}", cmd, attempt, e);
            }
        }
        if attempt < max_retries {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    false
}

pub fn uninstall_autostart() -> Result<String, String> {
    // Common paths
    let mut bin_path = home_dir();
    bin_path.push(".local/bin/ztl");

    let os = std::env::consts::OS;
    match os {
        "linux" => {
            info!("Uninstalling Linux autostart configuration...");
            
            // systemd --user cleanup with better error handling
            if run_command_with_retry("systemctl", &["--user", "stop", "ztl.service"], 2) {
                info!("Successfully stopped ztl.service");
            }
            if run_command_with_retry("systemctl", &["--user", "disable", "ztl.service"], 2) {
                info!("Successfully disabled ztl.service");
            }
            
            // remove unit file
            let mut unit_file = home_dir();
            unit_file.push(".config/systemd/user/ztl.service");
            remove_file_if_exists(&unit_file);
            
            // Reload systemd daemon
            run_command_with_retry("systemctl", &["--user", "daemon-reload"], 2);

            // XDG autostart desktop entry
            let mut desktop_file = home_dir();
            desktop_file.push(".config/autostart/ztl.desktop");
            remove_file_if_exists(&desktop_file);

            // Kill any user processes still running from ~/.local/bin/ztl
            if run_command_with_retry("pkill", &["-f", bin_path.to_string_lossy().as_ref()], 2) {
                info!("Successfully terminated running ZTL processes");
            }

            // Remove installed binary
            remove_file_if_exists(&bin_path);
            Ok("Successfully removed Linux autostart entries and binary".to_string())
        }
        "macos" => {
            info!("Uninstalling macOS autostart configuration...");
            
            // LaunchAgent cleanup with improved error handling
            let mut plist = home_dir();
            plist.push("Library/LaunchAgents/com.ztl.agent.plist");

            // Determine GUI domain with better error handling
            let uid = Command::new("id")
                .arg("-u")
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| {
                    warn!("Failed to get UID, using default 501");
                    "501".to_string()
                });
            let domain = format!("gui/{}", uid);
            let service_target = format!("{}/com.ztl.agent", domain);
            let plist_path = plist.to_string_lossy().to_string();

            // Try multiple approaches to stop the service
            info!("Stopping LaunchAgent service...");
            let stop_methods = [
                ("launchctl", vec!["stop", &service_target]),
                ("launchctl", vec!["bootout", &domain, &plist_path]),
                ("launchctl", vec!["unload", &plist_path]), // Fallback for older macOS
            ];
            
            for (cmd, args) in stop_methods.iter() {
                if run_command_with_retry(cmd, &args.iter().map(|s| s.as_ref()).collect::<Vec<_>>(), 1) {
                    info!("Successfully stopped service using: {} {}", cmd, args.join(" "));
                    break;
                }
            }
            
            remove_file_if_exists(&plist);

            // Kill any user processes still running from ~/.local/bin/ztl
            if run_command_with_retry("pkill", &["-f", bin_path.to_string_lossy().as_ref()], 2) {
                info!("Successfully terminated running ZTL processes");
            }

            // Remove installed binary
            remove_file_if_exists(&bin_path);
            Ok("Successfully removed macOS autostart LaunchAgent and binary".to_string())
        }
        other => Err(format!("Unsupported OS: {}", other)),
    }
}

fn ensure_dir(p: &PathBuf) -> Result<(), String> {
    fs::create_dir_all(p).map_err(|e| format!("failed to create {}: {}", p.display(), e))
}

fn write_file(path: &PathBuf, content: &str, mode: Option<u32>) -> Result<(), String> {
    if let Some(m) = mode {
        // create with perms
        let mut f = fs::File::create(path).map_err(|e| format!("create {}: {}", path.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(m))
                .map_err(|e| format!("chmod {}: {}", path.display(), e))?;
        }
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {}", path.display(), e))?;
        Ok(())
    } else {
        fs::write(path, content).map_err(|e| format!("write {}: {}", path.display(), e))
    }
}

fn copy_current_exe_to_local_bin() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    let mut install_dir = home_dir();
    install_dir.push(".local/bin");
    ensure_dir(&install_dir)?;

    let mut dest = install_dir.clone();
    dest.push("ztl");

    fs::copy(&exe, &dest).map_err(|e| format!("copy {} -> {}: {}", exe.display(), dest.display(), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {}", dest.display(), e))?;
    }

    Ok(dest)
}

fn install_linux_xdg(dest_bin: &PathBuf) -> Result<(), String> {
    let mut autostart_dir = home_dir();
    autostart_dir.push(".config/autostart");
    ensure_dir(&autostart_dir)?;

    let mut desktop_file = autostart_dir;
    desktop_file.push("ztl.desktop");

    let content = format!(
        "[Desktop Entry]\nType=Application\nName=ZTL\nComment=Zero Time Link File Server\nExec={}\nTerminal=false\nX-GNOME-Autostart-enabled=true\nStartupNotify=true\nIcon=network-server\nCategories=Network;FileTransfer;\nStartupWMClass=ztl\n",
        dest_bin.display()
    );

    write_file(&desktop_file, &content, Some(0o644))
}

fn install_linux_systemd_user(dest_bin: &PathBuf) -> Result<(), String> {
    // Check if systemctl is available
    let has_systemctl = Command::new("sh").arg("-c").arg("command -v systemctl").status();
    if !has_systemctl.as_ref().map(|s| s.success()).unwrap_or(false) {
        info!("systemctl not available, skipping systemd user service installation");
        return Ok(());
    }

    info!("Installing systemd user service...");
    let mut unit_dir = home_dir();
    unit_dir.push(".config/systemd/user");
    ensure_dir(&unit_dir)?;

    let mut unit_file = unit_dir.clone();
    unit_file.push("ztl.service");

    let unit = format!(
        "[Unit]\nDescription=ZTL (Zero Time Link) user service\nAfter=default.target\nStartLimitIntervalSec=300\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart={}\nRestart=always\nRestartSec=10\nUser=%i\nEnvironment=HOME=%h\nWorkingDirectory=%h\n\n[Install]\nWantedBy=default.target\n",
        dest_bin.display()
    );
    write_file(&unit_file, &unit, Some(0o644))?;

    // Reload daemon and enable/start service with retry logic
    if run_command_with_retry("systemctl", &["--user", "daemon-reload"], 2) {
        info!("Successfully reloaded systemd daemon");
    }
    
    if run_command_with_retry("systemctl", &["--user", "enable", "ztl.service"], 2) {
        info!("Successfully enabled ztl.service");
    }
    
    if run_command_with_retry("systemctl", &["--user", "start", "ztl.service"], 2) {
        info!("Successfully started ztl.service");
    } else {
        warn!("Failed to start ztl.service immediately, but it will start on next login");
    }
    
    Ok(())
}

fn install_macos_launch_agent(dest_bin: &PathBuf) -> Result<(), String> {
    info!("Installing macOS LaunchAgent...");
    
    let mut agents = home_dir();
    agents.push("Library/LaunchAgents");
    ensure_dir(&agents)?;

    let mut plist = agents.clone();
    plist.push("com.ztl.agent.plist");

    // Ensure logs directory exists
    let mut logs_dir = home_dir();
    logs_dir.push("Library/Logs");
    ensure_dir(&logs_dir)?;

    let content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.ztl.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>{}/Library/Logs/ztl.log</string>
  <key>StandardErrorPath</key>
  <string>{}/Library/Logs/ztl.err</string>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
"#,
        dest_bin.display(),
        home_dir().display(),
        home_dir().display()
    );

    write_file(&plist, &content, Some(0o644))?;

    // Determine current user UID for GUI session domain
    let uid = Command::new("id")
        .arg("-u")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| {
            warn!("Failed to get UID, using default 501");
            "501".to_string()
        });

    let domain = format!("gui/{}", uid);
    let service_target = format!("{}/com.ztl.agent", domain);
    let plist_path = plist.to_string_lossy().to_string();

    // Stop any existing instance first
    info!("Stopping any existing LaunchAgent instance...");
    let _ = Command::new("launchctl")
        .args(["bootout", &domain, &plist_path])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // Bootstrap (load) the agent with retry logic
    info!("Loading LaunchAgent...");
    if run_command_with_retry("launchctl", &["bootstrap", &domain, &plist_path], 3) {
        info!("Successfully bootstrapped LaunchAgent");
    } else {
        warn!("Failed to bootstrap LaunchAgent, trying legacy load method");
        run_command_with_retry("launchctl", &["load", &plist_path], 2);
    }

    // Enable the service
    if run_command_with_retry("launchctl", &["enable", &service_target], 2) {
        info!("Successfully enabled LaunchAgent");
    }

    // Start the service immediately
    info!("Starting LaunchAgent...");
    if run_command_with_retry("launchctl", &["kickstart", "-k", &service_target], 2) {
        info!("Successfully started LaunchAgent");
    } else {
        warn!("Failed to start LaunchAgent immediately, but it will start on next login");
    }

    Ok(())
}

pub fn install_autostart() -> Result<String, String> {
    info!("Starting autostart installation...");
    
    // install binary for current user
    let dest_bin = copy_current_exe_to_local_bin()?;
    info!("Binary installed to: {}", dest_bin.display());

    // create data dir
    let mut data_dir = home_dir();
    data_dir.push(".local/share/ztl");
    ensure_dir(&data_dir)?;
    info!("Data directory created: {}", data_dir.display());

    let os = std::env::consts::OS;
    match os {
        "linux" => {
            info!("Installing Linux autostart configuration...");
            install_linux_xdg(&dest_bin)?;
            info!("XDG autostart entry created");
            
            // Try systemd user service as well (best-effort)
            match install_linux_systemd_user(&dest_bin) {
                Ok(_) => info!("Systemd user service installed successfully"),
                Err(e) => warn!("Systemd user service installation failed (non-critical): {}", e),
            }
            
            Ok(format!("Successfully configured Linux autostart. Binary: {}", dest_bin.display()))
        }
        "macos" => {
            info!("Installing macOS autostart configuration...");
            install_macos_launch_agent(&dest_bin)?;
            Ok(format!("Successfully configured macOS autostart. Binary: {}", dest_bin.display()))
        }
        other => Err(format!("Unsupported OS: {}", other)),
    }
}
