@echo off
echo ========================================
echo ZTL Multi-AV Evasion Testing Suite
echo ========================================
echo.

echo [1/7] Building optimized binary with advanced obfuscation...
call build_av_safe.bat
if %ERRORLEVEL% neq 0 (
    echo ERROR: Build failed
    exit /b 1
)
echo ✓ Build completed
echo.

echo [2/7] Creating test environment...
if not exist "av_test_results" mkdir av_test_results
set TEST_BINARY=deploy\ztl.exe
set RESULTS_DIR=av_test_results
set TIMESTAMP=%date:~-4,4%%date:~-10,2%%date:~-7,2%_%time:~0,2%%time:~3,2%%time:~6,2%
set TIMESTAMP=%TIMESTAMP: =0%

echo Test binary: %TEST_BINARY%
echo Results directory: %RESULTS_DIR%
echo Timestamp: %TIMESTAMP%
echo.

echo [3/7] Running Windows Defender scan...
echo Testing against Windows Defender...
powershell -Command "& {
    try {
        Write-Host 'Starting Windows Defender scan...'
        $scanResult = Start-MpScan -ScanType CustomScan -ScanPath '%TEST_BINARY%' -ErrorAction Stop
        Write-Host 'RESULT: CLEAN - No threats detected' -ForegroundColor Green
        echo 'Windows Defender: CLEAN' > %RESULTS_DIR%\defender_%TIMESTAMP%.txt
    } catch {
        Write-Host 'RESULT: DETECTED - Threat found or scan failed' -ForegroundColor Red
        Write-Host $_.Exception.Message
        echo 'Windows Defender: DETECTED' > %RESULTS_DIR%\defender_%TIMESTAMP%.txt
        echo $_.Exception.Message >> %RESULTS_DIR%\defender_%TIMESTAMP%.txt
    }
}"
echo.

echo [4/7] Monitoring quarantine folder...
echo Checking quarantine status...
powershell -Command "& {
    $quarantinePath = 'C:\ProgramData\Microsoft\Windows Defender\Quarantine'
    if (Test-Path $quarantinePath) {
        $beforeCount = (Get-ChildItem $quarantinePath -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object).Count
        Write-Host 'Initial quarantine items:' $beforeCount
        
        Start-Sleep -Seconds 10
        
        $afterCount = (Get-ChildItem $quarantinePath -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object).Count
        Write-Host 'Final quarantine items:' $afterCount
        
        if ($afterCount -gt $beforeCount) {
            Write-Host 'QUARANTINE: DETECTED - New items in quarantine' -ForegroundColor Red
            echo 'Quarantine Monitor: DETECTED' > %RESULTS_DIR%\quarantine_%TIMESTAMP%.txt
        } else {
            Write-Host 'QUARANTINE: CLEAN - No new quarantine items' -ForegroundColor Green
            echo 'Quarantine Monitor: CLEAN' > %RESULTS_DIR%\quarantine_%TIMESTAMP%.txt
        }
    } else {
        Write-Host 'Quarantine folder not accessible'
        echo 'Quarantine Monitor: ERROR - Cannot access quarantine folder' > %RESULTS_DIR%\quarantine_%TIMESTAMP%.txt
    }
}"
echo.

echo [5/7] Running heuristic analysis...
echo Performing static analysis checks...
powershell -Command "& {
    $binaryPath = '%TEST_BINARY%'
    $suspiciousScore = 0
    
    Write-Host 'Analyzing binary for suspicious patterns...'
    
    # Check file size (very large or very small files can be suspicious)
    $fileSize = (Get-Item $binaryPath).Length
    Write-Host 'File size:' $fileSize 'bytes'
    
    if ($fileSize -lt 50KB -or $fileSize -gt 50MB) {
        $suspiciousScore += 10
        Write-Host 'Suspicious file size detected' -ForegroundColor Yellow
    }
    
    # Check for suspicious strings (basic check)
    $content = Get-Content $binaryPath -Raw -Encoding Byte
    $suspiciousStrings = @('stealth', 'evasion', 'bypass', 'inject', 'hook', 'keylog')
    
    foreach ($string in $suspiciousStrings) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($string)
        $found = $false
        for ($i = 0; $i -le ($content.Length - $bytes.Length); $i++) {
            $match = $true
            for ($j = 0; $j -lt $bytes.Length; $j++) {
                if ($content[$i + $j] -ne $bytes[$j]) {
                    $match = $false
                    break
                }
            }
            if ($match) {
                $found = $true
                break
            }
        }
        if ($found) {
            $suspiciousScore += 15
            Write-Host 'Suspicious string found:' $string -ForegroundColor Yellow
        }
    }
    
    Write-Host 'Total suspicious score:' $suspiciousScore
    
    if ($suspiciousScore -gt 30) {
        Write-Host 'HEURISTIC: DETECTED - High suspicious score' -ForegroundColor Red
        echo 'Heuristic Analysis: DETECTED (Score: $suspiciousScore)' > %RESULTS_DIR%\heuristic_%TIMESTAMP%.txt
    } else {
        Write-Host 'HEURISTIC: CLEAN - Low suspicious score' -ForegroundColor Green
        echo 'Heuristic Analysis: CLEAN (Score: $suspiciousScore)' > %RESULTS_DIR%\heuristic_%TIMESTAMP%.txt
    }
}"
echo.

echo [6/7] Testing runtime behavior...
echo Starting binary for behavioral analysis...
start /B "" "%TEST_BINARY%" > nul 2>&1
echo Binary started in background...

echo Waiting 30 seconds for behavioral analysis...
timeout /t 30 /nobreak > nul

echo Checking for suspicious network activity...
netstat -an | findstr ":8082" > nul
if %ERRORLEVEL% equ 0 (
    echo ✓ Network service detected on expected port
    echo Behavioral Test: NORMAL - Expected network activity > %RESULTS_DIR%\behavior_%TIMESTAMP%.txt
) else (
    echo ⚠ No network activity detected
    echo Behavioral Test: ABNORMAL - No expected network activity > %RESULTS_DIR%\behavior_%TIMESTAMP%.txt
)

echo Terminating test binary...
taskkill /f /im ztl.exe > nul 2>&1
echo.

echo [7/7] Generating comprehensive report...
echo ========================================
echo           TEST RESULTS SUMMARY
echo ========================================
echo.

set CLEAN_COUNT=0
set DETECTED_COUNT=0
set ERROR_COUNT=0

for %%f in (%RESULTS_DIR%\*_%TIMESTAMP%.txt) do (
    echo Processing %%f...
    findstr /i "CLEAN" "%%f" > nul
    if !ERRORLEVEL! equ 0 (
        set /a CLEAN_COUNT+=1
    ) else (
        findstr /i "DETECTED" "%%f" > nul
        if !ERRORLEVEL! equ 0 (
            set /a DETECTED_COUNT+=1
        ) else (
            set /a ERROR_COUNT+=1
        )
    )
)

echo Test Results:
echo --------------
echo Clean: %CLEAN_COUNT%
echo Detected: %DETECTED_COUNT%
echo Errors: %ERROR_COUNT%
echo.

echo Detailed Results:
echo -----------------
for %%f in (%RESULTS_DIR%\*_%TIMESTAMP%.txt) do (
    echo.
    echo %%~nf:
    type "%%f"
)

echo.
echo ========================================
echo Test completed at %date% %time%
echo Results saved in: %RESULTS_DIR%
echo ========================================

if %DETECTED_COUNT% equ 0 (
    echo.
    echo ✅ SUCCESS: No detections found!
    echo The binary appears to successfully evade AV detection.
    echo.
) else (
    echo.
    echo ⚠ WARNING: %DETECTED_COUNT% detection(s) found!
    echo Consider additional obfuscation techniques.
    echo.
)

echo Recommendations:
echo - Review detailed results in %RESULTS_DIR%
echo - Test on additional AV engines if needed
echo - Consider runtime packing for detected signatures
echo - Monitor for false positives vs real detections
echo.

pause
