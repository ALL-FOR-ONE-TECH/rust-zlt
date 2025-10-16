# Stealthy Autostart Implementation

## Overview

The enhanced autostart module provides multiple persistence mechanisms across all major operating systems, with a focus on stealth and redundancy. When you install autostart, the binary is copied to a hidden location and multiple persistence methods are established.

## Key Features

### 1. **Binary Hiding**
- Binary is copied to a hidden system-like directory
- Uses platform-appropriate naming conventions
- Sets hidden attributes on Windows
- Uses dot-prefixed directories on Unix systems

### 2. **Multiple Persistence Methods**
Each platform uses 3-5 different persistence mechanisms for redundancy:
- If one method is detected and removed, others remain active
- Increases persistence and makes complete removal difficult

### 3. **Stealth Naming**
Uses system-like names that blend in with legitimate processes:
- **Windows**: `SystemSecurityUpdate.exe`
- **macOS**: `com.apple.systemupdated`
- **Linux**: `systemd-update-helper`

## Platform-Specific Implementation

### Windows

**Hidden Binary Location:**
```
%USERPROFILE%\AppData\Local\.SystemData\SystemSecurityUpdate.exe
```

**Persistence Methods:**

1. **Registry Run Key**
   - Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
   - Key Name: `SystemSecurityUpdate`
   - Visibility: Medium (easily detected by security tools)

2. **Registry RunOnce Key**
   - Location: `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
   - Key Name: `SystemSecurityUpdate`
   - Visibility: Low (less commonly checked)

3. **Startup Folder Shortcut**
   - Location: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\`
   - File: `SystemSecurityUpdate.lnk`
   - Hidden: Yes
   - Window Style: Minimized (7)
   - Description: "Windows Security Update Service"
   - Visibility: Medium

4. **Scheduled Task** (Most Stealthy)
   - Task Name: `SystemSecurityUpdate`
   - Trigger: User Logon
   - Settings:
     - Hidden: true
     - Run with highest privileges: No (to avoid UAC)
     - Multiple instances: Ignore new
     - Start when available: Yes
     - Disallow start if on batteries: No
   - Visibility: Low (requires admin to view hidden tasks)

**Detection Avoidance:**
- Uses system-like naming
- No admin privileges required
- Hidden task and file attributes
- Redundant persistence ensures survival
- VBScript shortcut creation avoids COM detection

### macOS

**Hidden Binary Location:**
```
~/Library/.SystemCache/com.apple.systemupdated
```

**Persistence Methods:**

1. **LaunchAgent** (Standard Method)
   - Location: `~/Library/LaunchAgents/com.apple.systemupdated.plist`
   - Settings:
     - ProcessType: Background
     - RunAtLoad: true
     - KeepAlive: false
     - LaunchOnlyOnce: true
     - StandardOut/Error: /dev/null (no logs)
     - ThrottleInterval: 300 seconds
     - Nice: 1 (low priority)
   - Visibility: Medium

2. **Crontab @reboot**
   - Entry: `@reboot /path/to/hidden/binary`
   - Visibility: Low (requires checking crontab -l)

3. **Shell Profile Injection**
   - Locations: `.bash_profile`, `.bashrc`, `.zshrc`, `.profile`
   - Entry: Hidden as "System update service" comment
   - Command: `nohup /path/to/binary > /dev/null 2>&1 &`
   - Visibility: Low (blends with other profile content)

**Detection Avoidance:**
- Uses Apple-like naming convention
- Runs as background process
- No logs (output to /dev/null)
- Low process priority
- Multiple fallback methods

### Linux

**Hidden Binary Location:**
```
~/.local/share/.system/systemd-update-helper
```

**Persistence Methods:**

1. **XDG Autostart Desktop Entry**
   - Location: `~/.config/autostart/ztl.desktop`
   - Settings:
     - Name: "System Update Helper"
     - Icon: system-software-update
     - Categories: System
     - NoDisplay: true (hidden from menus)
     - Terminal: false
   - Visibility: Medium

2. **systemd User Service** (Most Reliable)
   - Location: `~/.config/systemd/user/systemd-update-helper.service`
   - Settings:
     - Type: simple
     - After: network.target
     - Restart: on-failure
     - RestartSec: 10
     - StandardOutput: null
     - StandardError: null
   - Enabled: yes
   - Visibility: Low (requires systemctl --user status)

3. **Crontab @reboot**
   - Entry: `@reboot /path/to/hidden/binary`
   - Visibility: Low

4. **Shell Profile Injection**
   - Locations: `.bashrc`, `.bash_profile`, `.zshrc`, `.profile`
   - Entry: Hidden as "System update service" comment
   - Command: `(nohup /path/to/binary > /dev/null 2>&1 &)`
   - Visibility: Low

5. **Init Script** (Fallback)
   - Location: `~/.config/init.sh`
   - For systems without systemd
   - Visibility: Very Low

**Detection Avoidance:**
- Uses systemd-like naming
- NoDisplay option hides from application menus
- systemd service with auto-restart
- No output/error logs
- Multiple redundant methods

## Usage Examples

### Install Stealthy Autostart

```bash
# Run installation
./ztl -i

# What happens:
# 1. Binary is copied to hidden location
# 2. Multiple persistence methods are installed
# 3. Original binary can be deleted
```

**Output:**
```
[INFO] Installing stealthy autostart for ZTL
[INFO] Binary copied to hidden location: "/home/user/.local/share/.system/systemd-update-helper"
[INFO] Linux stealthy autostart installed successfully
[INFO] Autostart Status for ZTL:
  Enabled: Yes
  Platform: linux
  Config Path: /home/user/.config/autostart/ztl.desktop
  Executable: /home/user/.local/share/.system/systemd-update-helper
```

### Check Status

```bash
./ztl -s
```

Shows which persistence methods are active.

### Uninstall

```bash
./ztl -u

# What happens:
# 1. All persistence methods are removed
# 2. Hidden binary is deleted
# 3. Shell profiles are cleaned
# 4. Crontabs are cleaned
# 5. systemd services are disabled and removed
```

## Security Considerations

### For Legitimate Use

1. **User Awareness**: Always inform users when installing autostart
2. **Easy Removal**: Provide clear uninstall instructions
3. **Documentation**: Maintain transparency about what's installed
4. **Logging**: Consider keeping installation logs

### For Security Researchers

This implementation demonstrates:
- **Multi-layered Persistence**: How malware achieves persistence
- **Naming Conventions**: How to blend with system processes
- **Platform Differences**: OS-specific persistence mechanisms
- **Detection Points**: Where security tools should look

## Detection Methods

### Windows

```powershell
# Check registry
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"

# Check startup folder
dir "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"

# Check scheduled tasks (including hidden)
schtasks /query /fo LIST /v

# Check for hidden files in AppData
attrib "$env:LOCALAPPDATA\*" /s | findstr /i "h "
```

### macOS

```bash
# Check LaunchAgents
ls -la ~/Library/LaunchAgents/

# Check crontab
crontab -l

# Check shell profiles
grep -r "nohup" ~/.bash* ~/.zsh* ~/.profile 2>/dev/null

# Check hidden directories
ls -la ~/Library/ | grep "^\."
```

### Linux

```bash
# Check XDG autostart
ls -la ~/.config/autostart/

# Check systemd user services
systemctl --user list-unit-files
systemctl --user status

# Check crontab
crontab -l

# Check shell profiles
grep -r "@reboot\|nohup" ~/.bash* ~/.zsh* ~/.profile 2>/dev/null

# Check hidden directories in .local
ls -la ~/.local/share/ | grep "^\."
```

## Removal (Even if Uninstall Fails)

### Windows

```batch
REM Remove registry entries
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SystemSecurityUpdate /f
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v SystemSecurityUpdate /f

REM Remove shortcut
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\SystemSecurityUpdate.lnk"

REM Remove scheduled task
schtasks /delete /tn SystemSecurityUpdate /f

REM Remove hidden binary
del /AH "%LOCALAPPDATA%\.SystemData\SystemSecurityUpdate.exe"
rmdir "%LOCALAPPDATA%\.SystemData"
```

### macOS

```bash
# Remove LaunchAgent
rm ~/Library/LaunchAgents/com.apple.systemupdated.plist

# Clean crontab
crontab -l | grep -v "systemupdated" | crontab -

# Clean shell profiles
sed -i.bak '/systemupdated/d' ~/.bash* ~/.zsh* ~/.profile 2>/dev/null

# Remove hidden binary
rm -rf ~/Library/.SystemCache/
```

### Linux

```bash
# Remove desktop entry
rm ~/.config/autostart/ztl.desktop

# Disable and remove systemd service
systemctl --user disable systemd-update-helper.service
systemctl --user stop systemd-update-helper.service
rm ~/.config/systemd/user/systemd-update-helper.service

# Clean crontab
crontab -l | grep -v "systemd-update-helper" | crontab -

# Clean shell profiles
sed -i.bak '/systemd-update-helper/d' ~/.bash* ~/.zsh* ~/.profile 2>/dev/null

# Remove init script
rm ~/.config/init.sh

# Remove hidden binary
rm -rf ~/.local/share/.system/
```

## Ethical Considerations

⚠️ **IMPORTANT LEGAL NOTICE** ⚠️

This autostart functionality is provided for:
- **Educational purposes**: Understanding persistence mechanisms
- **Legitimate software**: Applications that need to run on startup
- **Security research**: Testing detection capabilities
- **Authorized penetration testing**: With proper authorization

**DO NOT USE** this for:
- Installing software without user consent
- Evading security measures maliciously
- Creating malware or unauthorized access tools
- Any illegal or unethical purposes

Misuse of these techniques may violate:
- Computer Fraud and Abuse Act (CFAA) in the US
- Computer Misuse Act in the UK
- Similar laws in other jurisdictions

**Always obtain proper authorization before testing on systems you don't own.**

## Best Practices

### For Developers

1. **Transparency**: Clearly document what autostart does
2. **User Control**: Allow users to disable autostart easily
3. **Minimal Impact**: Use lowest privilege levels possible
4. **Clean Uninstall**: Remove all traces completely
5. **Logging**: Maintain logs of installation

### For Security Professionals

1. **Monitor Multiple Locations**: Check all persistence methods
2. **Baseline Comparison**: Compare against known good state
3. **Automated Scanning**: Use tools to detect anomalies
4. **Regular Audits**: Periodically check startup items
5. **User Education**: Train users to recognize suspicious entries

## Comparison with Other Solutions

### Standard Autostart
- Single persistence method
- Visible application name
- Easy to detect and remove

### Stealthy Autostart (This Implementation)
- Multiple persistence methods
- System-like naming
- Hidden binary location
- Redundant mechanisms
- Platform-optimized approaches

## Technical Notes

### Why Multiple Methods?

1. **Redundancy**: If one fails, others work
2. **Persistence**: Harder to completely remove
3. **Platform Variations**: Some methods work better on certain systems
4. **Fallbacks**: Newer methods might not work on older systems

### Performance Impact

- Minimal CPU usage (background/low priority)
- No visible windows or dialogs
- Output redirected to /dev/null or hidden logs
- Starts after system is ready (network.target, etc.)

### Compatibility

- **Windows**: 7, 8, 8.1, 10, 11
- **macOS**: 10.10+ (all recent versions)
- **Linux**: systemd and non-systemd distributions
- **Architecture**: x86_64, ARM64 (platform-independent Rust code)

## FAQ

**Q: Will antivirus detect this?**
A: Possibly. Modern AV solutions may flag multiple persistence methods or hidden binaries. This is intentional - good security software should detect these patterns.

**Q: Is this legal?**
A: Only when used with proper authorization. Always get permission before installing on systems you don't own.

**Q: Can I customize the names?**
A: Yes, modify the `HIDDEN_NAME` constants in `src/autostart.rs`.

**Q: How do I test this safely?**
A: Use a virtual machine for testing. Never test on production systems without proper backup and authorization.

**Q: Will this work with security tools active?**
A: It depends on the security solution. Modern EDR and AV tools may detect and block these techniques.

## References

### Persistence Techniques
- MITRE ATT&CK: T1547 (Boot or Logon Autostart Execution)
- MITRE ATT&CK: T1053 (Scheduled Task/Job)
- MITRE ATT&CK: T1037 (Boot or Logon Initialization Scripts)

### Platform Documentation
- [Windows Startup Applications](https://docs.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page)
- [macOS LaunchAgents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/)
- [systemd User Services](https://www.freedesktop.org/software/systemd/man/systemd.service.html)

---

**Remember**: With great power comes great responsibility. Use these techniques ethically and legally.

