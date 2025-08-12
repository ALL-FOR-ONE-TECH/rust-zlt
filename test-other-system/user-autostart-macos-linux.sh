#!/usr/bin/env bash
set -euo pipefail

# Cross-platform autostart installer for ZTL (Linux + macOS)
# - Copies the local ./ztl binary to ~/.local/bin/ztl
# - Configures autostart at user login
#   * Linux (Desktop): XDG autostart .desktop entry
#   * Linux (Optional): systemd --user service if available
#   * macOS: LaunchAgents plist
# - Starts ZTL now (if possible) and ensures it runs on subsequent logins

# ------------------------------
# Helpers
# ------------------------------
info() { echo "[INFO] $*"; }
ok()   { echo "[OK]  $*"; }
warn() { echo "[WARN] $*"; }
err()  { echo "[ERR] $*" >&2; }

OS="$(uname -s)"
ZTL_SRC="${ZTL_SRC:-./ztl}"
INSTALL_DIR="$HOME/.local/bin"
ZTL_BIN="$INSTALL_DIR/ztl"
DATA_DIR="$HOME/.local/share/ztl"

# ------------------------------
# Verify source binary
# ------------------------------
if [[ ! -f "$ZTL_SRC" ]]; then
  err "ZTL binary not found at $ZTL_SRC. Place the 'ztl' binary next to this script or set ZTL_SRC."
  exit 1
fi

# ------------------------------
# Install binary
# ------------------------------
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
cp "$ZTL_SRC" "$ZTL_BIN"
chmod +x "$ZTL_BIN"
ok "Installed ZTL to $ZTL_BIN"

# ------------------------------
# Linux: XDG Autostart (.desktop)
# ------------------------------
install_linux_xdg_autostart() {
  local autostart_dir="$HOME/.config/autostart"
  local desktop_file="$autostart_dir/ztl.desktop"
  mkdir -p "$autostart_dir"

  cat > "$desktop_file" <<EOF
[Desktop Entry]
Type=Application
Name=ZTL
Comment=Zero Time Link File Server
Exec=$ZTL_BIN
Terminal=false
X-GNOME-Autostart-enabled=true
StartupNotify=true
Icon=network-server
Categories=Network;FileTransfer;
StartupWMClass=ztl
EOF
  ok "Created XDG autostart entry: $desktop_file"
}

# ------------------------------
# Linux: systemd --user (optional)
# ------------------------------
install_linux_systemd_user() {
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found; skipping systemd --user setup"
    return 0
  fi

  # Check systemd --user is functional
  if ! systemctl --user show-environment >/dev/null 2>&1; then
    warn "systemd --user not active; skipping user service setup"
    return 0
  fi

  local unit_dir="$HOME/.config/systemd/user"
  local unit_file="$unit_dir/ztl.service"
  mkdir -p "$unit_dir"

  cat > "$unit_file" <<EOF
[Unit]
Description=ZTL (Zero Time Link) user service
After=default.target

[Service]
ExecStart=$ZTL_BIN
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF

  systemctl --user daemon-reload || true
  systemctl --user enable ztl.service || true
  systemctl --user start ztl.service || true
  ok "Installed systemd --user service: $unit_file (enabled + started)"
}

# ------------------------------
# macOS: LaunchAgent
# ------------------------------
install_macos_launch_agent() {
  local agents_dir="$HOME/Library/LaunchAgents"
  local plist="$agents_dir/com.ztl.agent.plist"
  mkdir -p "$agents_dir"

  # If already loaded, unload before overwriting
  if launchctl list | grep -q "com.ztl.agent"; then
    launchctl unload "$plist" >/dev/null 2>&1 || true
  fi

  cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.ztl.agent</string>

  <key>ProgramArguments</key>
  <array>
    <string>$ZTL_BIN</string>
  </array>

  <key>RunAtLoad</key>
  <true/>

  <key>KeepAlive</key>
  <true/>

  <key>StandardOutPath</key>
  <string>$HOME/Library/Logs/ztl.log</string>
  <key>StandardErrorPath</key>
  <string>$HOME/Library/Logs/ztl.err</string>
</dict>
</plist>
EOF

  # Load (and start) the agent
  launchctl load -w "$plist" || true
  ok "Installed LaunchAgent: $plist (loaded)"
}

# ------------------------------
# Start now (best-effort)
# ------------------------------
start_now_best_effort() {
  # If systemd user service was created, it is already started.
  # Otherwise, try direct start in background to give an immediate run this session.
  if ! pgrep -f "$ZTL_BIN" >/dev/null 2>&1; then
    nohup "$ZTL_BIN" >/dev/null 2>&1 &
    ok "Started ZTL in background for this session"
  else
    info "ZTL already running"
  fi
}

# ------------------------------
# Main dispatch
# ------------------------------
case "$OS" in
  Linux)
    info "Detected Linux"
    install_linux_xdg_autostart
    install_linux_systemd_user || true
    start_now_best_effort
    ;;
  Darwin)
    info "Detected macOS"
    install_macos_launch_agent
    start_now_best_effort
    ;;
  *)
    err "Unsupported OS: $OS. This script supports Linux and macOS."
    exit 1
    ;;
esac

ok "ZTL autostart configured for $OS"
echo "Binary: $ZTL_BIN"
echo "Data dir: $DATA_DIR"
