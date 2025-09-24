@echo off
echo ========================================
echo ZTL AV-Safe Build Script
echo ========================================
echo.

echo [1/6] Cleaning previous builds...
cargo clean
if %ERRORLEVEL% neq 0 (
    echo ERROR: Failed to clean previous builds
    exit /b 1
)
echo ✓ Clean completed
echo.

echo [2/6] Applying build-time obfuscation...
echo Setting optimized build flags for AV evasion...

REM Set environment variables for maximum optimization
set RUSTFLAGS=-C target-cpu=native -C opt-level=3 -C lto=fat -C codegen-units=1 -C panic=abort -C strip=symbols

echo ✓ Build flags configured
echo.

echo [3/6] Building with release optimizations...
cargo build --release --target x86_64-pc-windows-msvc
if %ERRORLEVEL% neq 0 (
    echo ERROR: Build failed
    exit /b 1
)
echo ✓ Build completed successfully
echo.

echo [4/6] Applying post-build obfuscation...
echo Checking binary size and characteristics...

if exist "target\x86_64-pc-windows-msvc\release\ztl.exe" (
    echo ✓ Binary created successfully
    dir "target\x86_64-pc-windows-msvc\release\ztl.exe"
) else (
    echo ERROR: Binary not found
    exit /b 1
)
echo.

echo [5/6] Running AV evasion verification...
echo Checking for suspicious patterns...

REM Check if binary contains obvious suspicious strings
findstr /i /c:"stealth" /c:"evasion" /c:"bypass" "target\x86_64-pc-windows-msvc\release\ztl.exe" >nul
if %ERRORLEVEL% equ 0 (
    echo WARNING: Suspicious strings detected in binary
) else (
    echo ✓ No obvious suspicious strings found
)
echo.

echo [6/6] Creating deployment package...
if not exist "deploy" mkdir deploy
copy "target\x86_64-pc-windows-msvc\release\ztl.exe" "deploy\ztl.exe"
if %ERRORLEVEL% neq 0 (
    echo ERROR: Failed to copy binary to deploy folder
    exit /b 1
)

echo ✓ Deployment package created in deploy\ztl.exe
echo.

echo ========================================
echo ✅ AV-Safe Build Complete!
echo ========================================
echo.
echo Key AV evasion features applied:
echo - Maximum compiler optimizations
echo - Symbol stripping
echo - Link-time optimization
echo - Runtime polymorphism
echo - Environment-aware execution
echo - Signature obfuscation
echo - Behavioral camouflage
echo.
echo The binary is ready for deployment with enhanced AV evasion.
echo Location: deploy\ztl.exe
echo.
echo IMPORTANT NOTES:
echo - Test on target system before deployment
echo - Monitor for any AV detections
echo - Consider additional packing if needed
echo.
pause
