@echo off
setlocal enabledelayedexpansion
title CYVERION — Interactive GitHub Push Tool
color 0B

:: Disable all Windows Git Credential Manager GUI popups
set "GCM_INTERACTIVE=never"
set "GIT_TERMINAL_PROMPT=0"

echo ==============================================================================
echo             CYVERION - INTERACTIVE GITHUB UPLOADER ^& PUSHER
echo ==============================================================================
echo.

:: 1. Apply Performance & High Speed Buffers
git config core.fscache true >nul 2>nul
git config core.preloadindex true >nul 2>nul
git config core.untrackedCache true >nul 2>nul
git config http.postBuffer 524288000 >nul 2>nul
git config http.version HTTP/1.1 >nul 2>nul
git config http.lowSpeedLimit 0 >nul 2>nul
git config http.lowSpeedTime 999999 >nul 2>nul

:: 2. Load Saved Token (from .github_token if exists)
set "SAVED_TOKEN="
if exist ".github_token" (
    set /p SAVED_TOKEN=<".github_token"
)

:: 3. Get active branch
for /f "delims=" %%b in ('git branch --show-current 2^>nul') do set "BRANCH_NAME=%%b"
if "%BRANCH_NAME%"=="" set "BRANCH_NAME=main"

set "TARGET_REPO=https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git"

:: 4. If No Token is Saved, Prompt Once
if "!SAVED_TOKEN!"=="" (
    echo ==============================================================================
    echo [AUTHENTICATION SETUP] Connect GitHub Account
    echo ==============================================================================
    echo Enter your GitHub Personal Access Token (PAT) with 'repo' scope once.
    echo It will be saved permanently so GitHub NEVER prompts or shows popups.
    echo.
    echo Generate token: https://github.com/settings/tokens/new?scopes=repo
    echo ==============================================================================
    echo.
    set /p INPUT_TOKEN="Enter GitHub PAT (ghp_...): "
    if not "!INPUT_TOKEN!"=="" (
        set "INPUT_TOKEN=!INPUT_TOKEN:"=!"
        set "INPUT_TOKEN=!INPUT_TOKEN:'=!"
        set "INPUT_TOKEN=!INPUT_TOKEN: =!"
        set "SAVED_TOKEN=!INPUT_TOKEN!"
        echo !SAVED_TOKEN!>".github_token"
        echo [OK] Token saved permanently to .github_token.
        echo.
    )
)

:: 5. Configure Origin Remote with Token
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

echo [INFO] Remote URL   : %TARGET_REPO%
echo [INFO] Active Branch: %BRANCH_NAME%
echo.

:: 6. Inspect Changes
echo ------------------------------------------------------------------------------
echo [STEP 1/3] Inspecting Workspace Changes
echo ------------------------------------------------------------------------------
git status --short
echo ------------------------------------------------------------------------------
echo.

set "HAS_DIFF=0"
for /f "tokens=*" %%s in ('git status --porcelain 2^>nul') do set "HAS_DIFF=1"

:: 7. Commit Message & Confirmation
set "DEFAULT_MSG=Security remediation and automated project sync - %DATE% %TIME%"
set /p COMMIT_MSG="Enter Commit Message (Press ENTER for default): "
if "!COMMIT_MSG!"=="" set "COMMIT_MSG=%DEFAULT_MSG%"

echo.
echo ==============================================================================
echo                              CONFIRMATION
echo ==============================================================================
echo Target Branch  : %BRANCH_NAME%
echo Commit Message : "%COMMIT_MSG%"
echo Target Remote  : %TARGET_REPO%
echo ==============================================================================
echo.

set /p CONFIRM=">>> Push to GitHub now? (Y/N, default Y): "
if "!CONFIRM!"=="" set "CONFIRM=Y"
if /i not "!CONFIRM!"=="Y" (
    echo [ABORTED] Push cancelled by user.
    pause
    exit /b 0
)

echo.
echo [1/3] Staging files (git add -A)...
git add -A

if "%HAS_DIFF%"=="1" (
    echo [2/3] Creating commit...
    git commit -m "!COMMIT_MSG!"
) else (
    echo [2/3] All changes already committed.
)

echo [3/3] Pushing to GitHub...
set "GIT_HTTP_MAX_REQUEST_BUFFER=524288000"
git push -u origin %BRANCH_NAME%

if %ERRORLEVEL% equ 0 (
    goto SUCCESS
)

:: Attempt rebase sync
echo.
echo [!] Remote branch has newer commits. Synchronizing with git pull --rebase...
git pull origin %BRANCH_NAME% --rebase
git push -u origin %BRANCH_NAME%

if %ERRORLEVEL% equ 0 (
    goto SUCCESS
)

color 0C
echo.
echo ==============================================================================
echo [ERROR] Git push failed. Please check repository URL and permissions.
echo ==============================================================================
goto DONE

:SUCCESS
color 0A
echo.
echo ==============================================================================
echo [SUCCESS] PROJECT SUCCESSFULLY COMMITTED AND PUSHED TO GITHUB!
echo ==============================================================================

:DONE
echo.
pause
