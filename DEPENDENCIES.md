# ZTL Dependencies and Build Requirements

This document lists all system dependencies, packages, and build requirements for ZTL (Zero Time Link).

## System Dependencies

### Linux (Ubuntu/Debian)

#### Essential Build Tools
```bash
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    pkg-config \
    cmake \
    clang \
    llvm
```

#### SSL/TLS Libraries
```bash
sudo apt-get install -y \
    libssl-dev \
    openssl
```

#### X11/XCB Libraries (for system integration)
```bash
sudo apt-get install -y \
    libxcb1-dev \
    libxcb-render0-dev \
    libxcb-shape0-dev \
    libxcb-xfixes0-dev
```

#### D-Bus Libraries (for system notifications)
```bash
sudo apt-get install -y \
    libdbus-1-dev
```

#### Compression Libraries
```bash
sudo apt-get install -y \
    libbz2-dev \
    zlib1g-dev
```

#### Complete Installation Command
```bash
sudo apt-get update && sudo apt-get install -y \
    build-essential \
    pkg-config \
    cmake \
    clang \
    llvm \
    libssl-dev \
    openssl \
    libxcb1-dev \
    libxcb-render0-dev \
    libxcb-shape0-dev \
    libxcb-xfixes0-dev \
    libdbus-1-dev \
    libbz2-dev \
    zlib1g-dev
```

### Linux Cross-Compilation (ARM64)

#### Cross-Compilation Tools
```bash
sudo apt-get install -y \
    gcc-aarch64-linux-gnu \
    g++-aarch64-linux-gnu
```

#### ARM64 Libraries
```bash
# Add ARM64 architecture
sudo dpkg --add-architecture arm64
sudo apt-get update

# Install ARM64 development libraries
sudo apt-get install -y \
    libssl-dev:arm64 \
    libxcb1-dev:arm64 \
    libxcb-render0-dev:arm64 \
    libxcb-shape0-dev:arm64 \
    libxcb-xfixes0-dev:arm64 \
    libdbus-1-dev:arm64 \
    libbz2-dev:arm64 \
    zlib1g-dev:arm64
```

### macOS

#### Homebrew Dependencies
```bash
# Install Homebrew if not already installed
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install required packages
brew update
brew install \
    pkg-config \
    openssl@3
```

#### Environment Variables for macOS
```bash
export OPENSSL_DIR=$(brew --prefix openssl@3)
export PKG_CONFIG_PATH=$(brew --prefix openssl@3)/lib/pkgconfig
```

## Rust Dependencies (Cargo.toml)

### Core Dependencies
- **tokio** - Async runtime
- **actix-web** - Web framework
- **reqwest** - HTTP client
- **serde** - Serialization
- **log** - Logging framework
- **env_logger** - Environment-based logging

### Cryptography
- **ring** - Cryptographic primitives
- **aes-gcm** - AES-GCM encryption
- **chacha20poly1305** - ChaCha20-Poly1305 encryption
- **argon2** - Password hashing
- **scrypt** - Alternative password hashing
- **blake3** - BLAKE3 hashing
- **hmac** - HMAC authentication
- **sha2** - SHA-256/SHA-512 hashing
- **ed25519-dalek** - Ed25519 signatures
- **hkdf** - Key derivation
- **zeroize** - Secure memory clearing

### System Integration
- **sys-info** - System information
- **dbus** - D-Bus integration (Linux)
- **notify-rust** - Desktop notifications

### File Handling
- **zip** - ZIP archive support
- **bzip2** - Bzip2 compression
- **flate2** - Gzip compression

### Network & Tunneling
- **ngrok** - Ngrok tunnel integration
- **trust-dns-resolver** - DNS resolution

### Utilities
- **uuid** - UUID generation
- **base64** - Base64 encoding
- **hex** - Hexadecimal encoding
- **rand** - Random number generation
- **once_cell** - Lazy static initialization

## Build Commands

### Local Development Build
```bash
# Debug build
cargo build

# Release build
cargo build --release
```

### Cross-Platform Builds

#### Linux x86_64
```bash
cargo build --release --target x86_64-unknown-linux-gnu
```

#### Linux ARM64 (using cross)
```bash
# Install cross if not already installed
cargo install cross --git https://github.com/cross-rs/cross

# Build for ARM64
cross build --release --target aarch64-unknown-linux-gnu
```

#### macOS Intel
```bash
cargo build --release --target x86_64-apple-darwin
```

#### macOS Apple Silicon
```bash
cargo build --release --target aarch64-apple-darwin
```

## Common Build Issues and Solutions

### Issue: `cannot find -lxcb`
**Solution**: Install XCB development libraries
```bash
sudo apt-get install -y libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

### Issue: `cannot find -lssl`
**Solution**: Install OpenSSL development libraries
```bash
# Linux
sudo apt-get install -y libssl-dev

# macOS
brew install openssl@3
export OPENSSL_DIR=$(brew --prefix openssl@3)
```

### Issue: `cannot find -ldbus-1`
**Solution**: Install D-Bus development libraries
```bash
sudo apt-get install -y libdbus-1-dev
```

### Issue: Cross-compilation linking errors
**Solution**: Ensure proper environment variables are set
```bash
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
```

## Runtime Dependencies

### Linux Runtime
- **glibc** (usually pre-installed)
- **OpenSSL** runtime libraries
- **D-Bus** daemon (for notifications)

### macOS Runtime
- **macOS 10.15+** (Catalina or later)
- **System OpenSSL** or Homebrew OpenSSL

## Optional Dependencies

### For Enhanced Features
- **systemd** (Linux) - For systemd user service autostart
- **launchd** (macOS) - For LaunchAgent autostart (built-in)
- **Desktop environment** (Linux) - For XDG autostart support

## Verification

### Check Dependencies
```bash
# Verify OpenSSL
openssl version

# Verify pkg-config
pkg-config --version

# Verify cross-compilation tools (if needed)
aarch64-linux-gnu-gcc --version
```

### Test Build
```bash
# Clean build to verify all dependencies
cargo clean
cargo build --release
```

This comprehensive list ensures ZTL can be built successfully across all supported platforms.
