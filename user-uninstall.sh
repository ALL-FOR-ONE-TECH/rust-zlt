#!/bin/bash

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Start uninstallation
echo -e "${YELLOW}Starting ZTL uninstallation...${NC}"

# Stop the ZTL service if running
echo -e "${YELLOW}Stopping ZTL service...${NC}"
if pgrep ztl > /dev/null; then
    killall ztl 2>/dev/null || true
    sleep 2
    # Force kill if still running
    if pgrep ztl > /dev/null; then
        killall -9 ztl 2>/dev/null || true
    fi
    echo -e "${GREEN}ZTL process stopped${NC}"
else
    echo -e "${YELLOW}No running ZTL process found${NC}"
fi

# Remove autostart entry
echo -e "${YELLOW}Removing autostart entry...${NC}"
if [ -f ~/.config/autostart/ztl.desktop ]; then
    rm -f ~/.config/autostart/ztl.desktop
    echo -e "${GREEN}Autostart entry removed${NC}"
else
    echo -e "${YELLOW}No autostart entry found${NC}"
fi

# Remove binary
echo -e "${YELLOW}Removing ZTL binary...${NC}"
if [ -f ~/.local/bin/ztl ]; then
    rm -f ~/.local/bin/ztl
    echo -e "${GREEN}ZTL binary removed${NC}"
else
    echo -e "${YELLOW}ZTL binary not found in ~/.local/bin${NC}"
fi

# Check and remove from /usr/local/bin if exists
if [ -f /usr/local/bin/ztl ]; then
    echo -e "${YELLOW}Removing ZTL from /usr/local/bin (requires sudo)${NC}"
    sudo rm -f /usr/local/bin/ztl
fi

# Note about data directory
echo -e "${YELLOW}Note: Data directory ~/.local/share/ztl has been preserved${NC}"
echo -e "${YELLOW}To remove all data, run: rm -rf ~/.local/share/ztl${NC}"

echo -e "${GREEN}ZTL has been successfully uninstalled!${NC}" 