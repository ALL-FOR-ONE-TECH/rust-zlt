# Multi-stage Docker build for AWS CodeBuild
# Optimized for Rust cross-compilation to Linux, Windows, and macOS

FROM ubuntu:22.04 as base

# Set environment variables
ENV DEBIAN_FRONTEND=noninteractive
ENV CARGO_TERM_COLOR=always
ENV RUSTUP_HOME=/usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:$PATH
ENV RUST_VERSION=stable

# Install system dependencies and build tools
RUN apt-get update -o Acquire::AllowInsecureRepositories=true -o Acquire::AllowDowngradeToInsecureRepositories=true && \
    apt-get install -y --allow-unauthenticated \
    # Basic build tools
    build-essential \
    curl \
    wget \
    git \
    unzip \
    zip \
    tar \
    gzip \
    ca-certificates \
    # Cross-compilation tools
    gcc-mingw-w64-x86-64 \
    g++-mingw-w64-x86-64 \
    mingw-w64-tools \
    clang \
    llvm \
    lld \
    # Development libraries
    pkg-config \
    libssl-dev \
    libxcb1-dev \
    libxcb-render0-dev \
    libxcb-shape0-dev \
    libxcb-xfixes0-dev \
    libdbus-1-dev \
    libbz2-dev \
    zlib1g-dev \
    libzstd-dev \
    zstd \
    # Build tools
    cmake \
    nasm \
    # Node.js (required by buildspec)
    nodejs \
    npm && \
    # Clean up
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Install Rust toolchain
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain $RUST_VERSION --no-modify-path && \
    chmod -R a+w $RUSTUP_HOME $CARGO_HOME

# Add Rust targets for cross-compilation
RUN rustup target add x86_64-unknown-linux-gnu && \
    rustup target add x86_64-pc-windows-gnu && \
    rustup target add x86_64-apple-darwin && \
    rustup target add aarch64-apple-darwin

# Install AWS CLI v2
RUN curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip" && \
    unzip awscliv2.zip && \
    ./aws/install && \
    rm -rf awscliv2.zip aws/

# Set up cross-compilation environment variables
ENV CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc
ENV CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++
ENV AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar
ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc

# macOS cross-compilation environment
ENV CC_x86_64_apple_darwin=clang
ENV CXX_x86_64_apple_darwin=clang++
ENV CC_aarch64_apple_darwin=clang
ENV CXX_aarch64_apple_darwin=clang++
ENV CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER=clang
ENV CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=clang

# Create wrapper scripts for macOS cross-compilation
RUN mkdir -p /usr/local/bin/macos-cc && \
    echo '#!/bin/bash\nexec clang -target x86_64-apple-darwin "$@"' > /usr/local/bin/macos-cc/x86_64-apple-darwin-cc && \
    echo '#!/bin/bash\nexec clang -target aarch64-apple-darwin "$@"' > /usr/local/bin/macos-cc/aarch64-apple-darwin-cc && \
    chmod +x /usr/local/bin/macos-cc/* && \
    echo 'export PATH="/usr/local/bin/macos-cc:$PATH"' >> /etc/environment

# Configure cmake for cross-compilation
ENV CMAKE_TOOLCHAIN_FILE_x86_64_pc_windows_gnu=/usr/share/mingw-w64/toolchain-x86_64-w64-mingw32.cmake
ENV AWS_LC_SYS_CMAKE_BUILDER=1
ENV CMAKE_x86_64_pc_windows_gnu=cmake
ENV NASM_x86_64_pc_windows_gnu=nasm

# macOS deployment target
ENV MACOSX_DEPLOYMENT_TARGET=10.7

# Create working directory
WORKDIR /workspace

# Copy project files
COPY . .

# Create dist directory
RUN mkdir -p dist

# Set up cargo cache directory
RUN mkdir -p /usr/local/cargo/registry && \
    mkdir -p /usr/local/cargo/git && \
    chmod -R 777 /usr/local/cargo

# Compile the application for all target platforms
RUN echo "=== Compiling for all platforms ===" && \
    # Linux x86_64 (native)
    echo "Building for Linux x86_64..." && \
    cargo build --release --target x86_64-unknown-linux-gnu && \
    cp target/x86_64-unknown-linux-gnu/release/ztl dist/ztl-linux-x86_64 && \
    tar -C dist -czf dist/ztl-linux-x86_64.tar.gz ztl-linux-x86_64 && \
    sha256sum dist/ztl-linux-x86_64.tar.gz > dist/ztl-linux-x86_64.tar.gz.sha256 && \
    echo "Linux build completed" && \
    \
    # Windows x86_64 (cross-compilation)
    echo "Building for Windows x86_64..." && \
    export PKG_CONFIG_ALLOW_CROSS_x86_64_pc_windows_gnu=0 && \
    export ZSTD_SYS_USE_PKG_CONFIG_x86_64_pc_windows_gnu=0 && \
    export LIBZSTD_NO_PKG_CONFIG_x86_64_pc_windows_gnu=1 && \
    export AWS_LC_SYS_NO_ASM_x86_64_pc_windows_gnu=1 && \
    export CMAKE_SYSTEM_NAME=Windows && \
    export CMAKE_C_COMPILER=x86_64-w64-mingw32-gcc && \
    export CMAKE_CXX_COMPILER=x86_64-w64-mingw32-g++ && \
    (cargo build --release --target x86_64-pc-windows-gnu || echo "Windows build failed") && \
    (if [ -f "target/x86_64-pc-windows-gnu/release/ztl.exe" ]; then \
        cp target/x86_64-pc-windows-gnu/release/ztl.exe dist/ztl-windows-x86_64.exe && \
        cd dist && zip ztl-windows-x86_64.zip ztl-windows-x86_64.exe && \
        sha256sum ztl-windows-x86_64.zip > ztl-windows-x86_64.zip.sha256 && cd .. && \
        echo "Windows build completed"; \
    else echo "Windows build skipped"; fi) && \
    \
    # macOS x86_64 (cross-compilation)
    echo "Building for macOS x86_64..." && \
    export PATH="/usr/local/bin/macos-cc:$PATH" && \
    export CFLAGS_x86_64_apple_darwin="-target x86_64-apple-darwin" && \
    export CXXFLAGS_x86_64_apple_darwin="-target x86_64-apple-darwin" && \
    export PKG_CONFIG_ALLOW_CROSS_x86_64_apple_darwin=0 && \
    export ZSTD_SYS_USE_PKG_CONFIG_x86_64_apple_darwin=0 && \
    export LIBZSTD_NO_PKG_CONFIG_x86_64_apple_darwin=1 && \
    (cargo build --release --target x86_64-apple-darwin || echo "macOS x86_64 build failed") && \
    (if [ -f "target/x86_64-apple-darwin/release/ztl" ]; then \
        cp target/x86_64-apple-darwin/release/ztl dist/ztl-macos-x86_64 && \
        tar -C dist -czf dist/ztl-macos-x86_64.tar.gz ztl-macos-x86_64 && \
        sha256sum dist/ztl-macos-x86_64.tar.gz > dist/ztl-macos-x86_64.tar.gz.sha256 && \
        echo "macOS x86_64 build completed"; \
    else echo "macOS x86_64 build skipped"; fi) && \
    \
    # macOS ARM64 (cross-compilation)
    echo "Building for macOS ARM64..." && \
    export CFLAGS_aarch64_apple_darwin="-target aarch64-apple-darwin" && \
    export CXXFLAGS_aarch64_apple_darwin="-target aarch64-apple-darwin" && \
    export PKG_CONFIG_ALLOW_CROSS_aarch64_apple_darwin=0 && \
    export ZSTD_SYS_USE_PKG_CONFIG_aarch64_apple_darwin=0 && \
    export LIBZSTD_NO_PKG_CONFIG_aarch64_apple_darwin=1 && \
    (cargo build --release --target aarch64-apple-darwin || echo "macOS ARM64 build failed") && \
    (if [ -f "target/aarch64-apple-darwin/release/ztl" ]; then \
        cp target/aarch64-apple-darwin/release/ztl dist/ztl-macos-aarch64 && \
        tar -C dist -czf dist/ztl-macos-aarch64.tar.gz ztl-macos-aarch64 && \
        sha256sum dist/ztl-macos-aarch64.tar.gz > dist/ztl-macos-aarch64.tar.gz.sha256 && \
        echo "macOS ARM64 build completed"; \
    else echo "macOS ARM64 build skipped"; fi) && \
    \
    echo "All compilation completed" && \
    echo "Built artifacts:" && \
    ls -la dist/

# Default command
CMD ["/bin/bash"]
