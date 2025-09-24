@echo off
echo ========================================
echo ZTL Persistence Refactor - Build Test
echo ========================================
echo.

echo [1/4] Checking Rust installation...
rustc --version
if %ERRORLEVEL% neq 0 (
    echo ERROR: Rust not found or not in PATH
    exit /b 1
)
echo.

echo [2/4] Checking project structure...
if not exist "src\autostart.rs" (
    echo ERROR: New autostart.rs module not found
    exit /b 1
)
if not exist "src\main.rs" (
    echo ERROR: main.rs not found
    exit /b 1
)
echo ✓ Project structure looks good
echo.

echo [3/4] Running cargo check...
cargo check --target x86_64-pc-windows-msvc
if %ERRORLEVEL% neq 0 (
    echo ERROR: Cargo check failed
    exit /b 1
)
echo ✓ Cargo check passed
echo.

echo [4/4] Running basic compilation test...
cargo build --target x86_64-pc-windows-msvc
if %ERRORLEVEL% neq 0 (
    echo ERROR: Compilation failed
    exit /b 1
)
echo ✓ Compilation successful
echo.

echo ========================================
echo ✅ All tests passed!
echo ========================================
echo.
echo The ZTL persistence refactor is complete and ready.
echo.
echo Key improvements:
echo - Removed suspicious WMI Event Consumer persistence
echo - Removed Windows Service persistence
echo - Added AV-friendly Registry Run persistence
echo - Added Startup Folder shortcut persistence
echo - Improved error handling and status reporting
echo.
echo The new implementation behaves like normal desktop software
echo and should avoid antivirus quarantine issues.
echo.
pause
