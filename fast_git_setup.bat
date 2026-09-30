@echo off
setlocal enabledelayedexpansion
title CYVERION — Git Speed & Buffer Optimizer
color 0B

echo ==============================================================================
echo             CYVERION - GIT SPEED ^& BUFFER OPTIMIZER (WINDOWS)
echo ==============================================================================
echo.
echo [*] Applying performance optimizations to Git...

:: 1. Performance configurations
git config --global core.fscache true
git config --global core.preloadindex true
git config --global core.untrackedCache true
git config --global core.compression 0
git config --global core.symlinks false
git config --global core.ignorecase true

:: 2. Network buffers to fix slow push / fetch errors & RPC failed errors
git config --global http.postBuffer 524288000
git config --global http.version HTTP/1.1
git config --global http.lowSpeedLimit 0
git config --global http.lowSpeedTime 999999
git config --global http.sslbackend schannel

:: 3. Local repository optimizations
if exist ".git" (
    git config core.fscache true
    git config core.preloadindex true
    git config core.untrackedCache true
    git config http.postBuffer 524288000
    git config http.version HTTP/1.1
    git config http.lowSpeedLimit 0
    git config http.lowSpeedTime 999999

    :: Remove any stale index lock
    if exist ".git\index.lock" (
        del /f /q ".git\index.lock" >nul 2>nul
        echo [*] Removed stale index.lock file.
    )

    :: Sanitize corrupted remote URL if needed
    for /f "delims=" %%r in ('git remote get-url origin 2^>nul') do set "CUR_REMOTE=%%r"
    if not "!CUR_REMOTE!"=="" (
        echo !CUR_REMOTE! | findstr /r "https://.*@github.com" >nul
        if !ERRORLEVEL! equ 0 (
            for /f "tokens=2 delims=@" %%a in ("!CUR_REMOTE!") do (
                git remote set-url origin https://%%a
                echo [*] Sanitized remote origin URL to: https://%%a
            )
        )
    )
)

echo.
color 0A
echo ==============================================================================
echo [SUCCESS] Git has been configured for ultra-fast push ^& fetch operations!
echo - File System Caching: ENABLED
echo - Untracked File Caching: ENABLED
echo - Network Post Buffer: 500 MB (Eliminates RPC/Fetch Errors)
echo - Protocol Version: HTTP/1.1 (Eliminates Connection Resets)
echo ==============================================================================
echo.
pause
