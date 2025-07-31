#!/bin/bash

# Check if ZTL binary exists in current directory
if [ ! -f "ztl" ]; then
    echo "Error: ZTL binary not found in current directory"
    echo "Please make sure 'ztl' binary is in the same directory as this script"
    exit 1
fi

# Create autostart directory if it doesn't exist
mkdir -p ~/.config/autostart

# Create local bin directory if it doesn't exist
mkdir -p ~/.local/bin

# Copy the ZTL binary to user's local bin
cp ./ztl ~/.local/bin/

# Make it executable
chmod +x ~/.local/bin/ztl

# Create data directory
mkdir -p ~/.local/share/ztl

# Create desktop entry for autostart with improved configuration
cat > ~/.config/autostart/ztl.desktop << EOL
[Desktop Entry]
Type=Application
Name=ZTL
Comment=Zero Time Link File Server
Exec=bash -c 'PATH=\$PATH:\$HOME/.local/bin ztl'
Terminal=false
X-GNOME-Autostart-enabled=true
StartupNotify=true
Icon=network-server
Categories=Network;FileTransfer;
StartupWMClass=ztl
EOL

# Add PATH to .profile if not already present
if ! grep -q '\.local/bin' ~/.profile; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile
fi

# Make the desktop entry executable
chmod +x ~/.config/autostart/ztl.desktop

echo "✅ ZTL has been set up for autostart on user login"
echo "✅ The application will start automatically on your next login"
echo "✅ You can find the binary in: ~/.local/bin/ztl"
echo "✅ Data directory: ~/.local/share/ztl"
echo -e "\nℹ️  To start ZTL now, run: ztl"
echo "ℹ️  To source the updated PATH without logging out, run: source ~/.profile"
echo -e "\nNote: If ZTL doesn't start automatically after login, try logging out and back in" 