@echo off
setlocal enabledelayedexpansion
title CYVERION — 1-Click Fast GitHub Push Tool
color 0B

:: Disable all Windows Git Credential Manager GUI popups
set "GCM_INTERACTIVE=never"
set "GIT_TERMINAL_PROMPT=0"

echo ==============================================================================
echo             CYVERION - 1-CLICK HIGH-SPEED GITHUB PUSHER
echo ==============================================================================
echo.

:: 1. Performance & Network Optimization for Git
git config core.fscache true >nul 2>nul
git config core.preloadindex true >nul 2>nul
git config core.untrackedCache true >nul 2>nul
git config http.postBuffer 524288000 >nul 2>nul
git config http.version HTTP/1.1 >nul 2>nul
git config http.lowSpeedLimit 0 >nul 2>nul
git config http.lowSpeedTime 999999 >nul 2>nul

:: 2. Load Saved Token (from .github_token or .env)
set "SAVED_TOKEN="
if exist ".github_token" (
    set /p SAVED_TOKEN=<".github_token"
)
if "!SAVED_TOKEN!"=="" (
    if defined GITHUB_TOKEN set "SAVED_TOKEN=!GITHUB_TOKEN!"
)

:: 3. Target Branch & Repository
for /f "delims=" %%b in ('git branch --show-current 2^>nul') do set "BRANCH=%%b"
if "%BRANCH%"=="" set "BRANCH=main"

set "TARGET_REPO=https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git"

:: 4. If No Token is Saved Yet, Ask ONCE and Store Permanently (No GUI popup)
if "!SAVED_TOKEN!"=="" (
    echo ==============================================================================
    echo [ONE-TIME SETUP] Connect Your GitHub Account
    echo ==============================================================================
    echo To push automatically with ZERO popups, enter your GitHub Personal
    echo Access Token (PAT) once. It will be saved permanently on your machine.
    echo.
    echo Generate a PAT token with 'repo' scope at:
    echo https://github.com/settings/tokens/new?scopes=repo^&description=CYVERION_Push
    echo ==============================================================================
    echo.
    set /p INPUT_TOKEN="Enter your GitHub PAT (starts with ghp_): "
    
    if not "!INPUT_TOKEN!"=="" (
        set "INPUT_TOKEN=!INPUT_TOKEN:"=!"
        set "INPUT_TOKEN=!INPUT_TOKEN:'=!"
        set "INPUT_TOKEN=!INPUT_TOKEN: =!"
        set "SAVED_TOKEN=!INPUT_TOKEN!"
        echo !SAVED_TOKEN!>".github_token"
        echo.
        echo [OK] Token saved permanently to .github_token.
        echo [OK] GitHub connection popup will NEVER appear again!
        echo.
    )
)

:: 5. Set Remote URL with Token (Bypasses GUI prompt completely)
if not "!SAVED_TOKEN!"=="" (
    set "HOST_PART=!TARGET_REPO:https://=!"
    git remote set-url origin https://!SAVED_TOKEN!@!HOST_PART! >nul 2>nul
    if %ERRORLEVEL% neq 0 (
        git remote add origin https://!SAVED_TOKEN!@!HOST_PART! >nul 2>nul
    )
) else (
    git remote set-url origin !TARGET_REPO! >nul 2>nul
    if %ERRORLEVEL% neq 0 (
        git remote add origin !TARGET_REPO! >nul 2>nul
    )
)

echo [*] Target Branch     : %BRANCH%
echo [*] Target Repository : %TARGET_REPO%
if not "!SAVED_TOKEN!"=="" (
    echo [*] Authentication    : Token Configured (Zero-Popup Mode)
) else (
    echo [*] Authentication    : Standard Mode
)
echo ==============================================================================
echo.

:: 6. Stage All Changes
echo [1/3] Staging all files (git add -A)...
git add -A

:: 7. Commit Changes
set "COMMIT_TIME=%DATE% %TIME%"
set "HAS_CHANGES="
for /f "tokens=*" %%s in ('git status --porcelain 2^>nul') do set "HAS_CHANGES=1"

if defined HAS_CHANGES (
    echo [2/3] Creating commit...
    git commit -m "1-Click Auto Upload - %COMMIT_TIME%"
) else (
    echo [2/3] Workspace clean - syncing local commits to GitHub...
)

:: 8. Push Directly to GitHub
echo [3/3] Pushing branch '%BRANCH%' to GitHub...
set "GIT_HTTP_MAX_REQUEST_BUFFER=524288000"
git push -u origin %BRANCH%

if %ERRORLEVEL% equ 0 (
    goto PUSH_SUCCESS
)

:: 9. Push Retry Handler (Handling Divergent Remote / Out-of-Sync)
echo.
echo [!] Remote branch has newer commits. Synchronizing with git pull --rebase...
git pull origin %BRANCH% --rebase
git push -u origin %BRANCH%

if %ERRORLEVEL% equ 0 (
    goto PUSH_SUCCESS
)

:PUSH_ERROR
echo.
color 0C
echo ==============================================================================
echo [ERROR] Git push could not be completed.
echo.
echo Common Solutions:
echo 1. Verify your Personal Access Token (PAT) has 'repo' permissions.
echo 2. Ensure repository exists at https://github.com/sivaprasathl57-ctrl/vapt-ai-platform
echo 3. To update your saved token, edit or delete the '.github_token' file.
echo ==============================================================================
goto FINISH

:PUSH_SUCCESS
echo.
color 0A
echo ==============================================================================
echo [SUCCESS] PROJECT COMMITTED AND PUSHED TO GITHUB WITHOUT ERRORS!
echo ==============================================================================
echo Target : %TARGET_REPO%
echo Branch : %BRANCH%
echo ==============================================================================

:FINISH
echo.
echo Press any key to exit...
pause >nul
