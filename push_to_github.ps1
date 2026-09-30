<#
.SYNOPSIS
    Automated Git Push & Upload Tool for GitHub
.DESCRIPTION
    Configures user identity, sets up authenticated remote with PAT/token,
    detects changes, prompts for confirmation, and pushes the project to GitHub.
#>

[CmdletBinding()]
param(
    [string]$Message,
    [switch]$AutoConfirm
)

$Host.UI.RawUI.WindowTitle = "GitHub Automated Upload Tool"

function Write-Header {
    param([string]$text)
    Write-Host "`n================================================================" -ForegroundColor Cyan
    Write-Host "  $text" -ForegroundColor White
    Write-Host "================================================================`n" -ForegroundColor Cyan
}

function Write-Success { param([string]$text) Write-Host "[SUCCESS] $text" -ForegroundColor Green }
function Write-Info { param([string]$text) Write-Host "[INFO] $text" -ForegroundColor Cyan }
function Write-Warn { param([string]$text) Write-Host "[WARNING] $text" -ForegroundColor Yellow }
function Write-Err { param([string]$text) Write-Host "[ERROR] $text" -ForegroundColor Red }

# 1. Verify Git
try {
    $gitVer = git --version
    Write-Info "Git detected: $gitVer"
} catch {
    Write-Err "Git is not installed or not in system PATH. Install it from https://git-scm.com/"
    Read-Host "Press Enter to exit"
    exit 1
}

# 2. Check / Init Repo
if (-not (Test-Path ".git")) {
    Write-Info "Initializing local Git repository..."
    git init
    git branch -M main
    Write-Success "Git repository initialized with default branch 'main'."
}

# 3. Configure Git User Identity
$gitUser = (git config user.name) 2>$null
$gitEmail = (git config user.email) 2>$null

if ([string]::IsNullOrWhiteSpace($gitUser)) {
    Write-Header "STEP 1/3: CONFIGURE GIT USER IDENTITY"
    $gitUser = Read-Host "Enter your GitHub Username"
    while ([string]::IsNullOrWhiteSpace($gitUser)) {
        $gitUser = Read-Host "Username cannot be empty. Enter GitHub Username"
    }
    git config --global user.name "$gitUser"
    Write-Success "Configured git user.name: $gitUser"
} else {
    Write-Info "Git Username: $gitUser"
}

if ([string]::IsNullOrWhiteSpace($gitEmail)) {
    $gitEmail = Read-Host "Enter your GitHub Email"
    while ([string]::IsNullOrWhiteSpace($gitEmail)) {
        $gitEmail = Read-Host "Email cannot be empty. Enter GitHub Email"
    }
    git config --global user.email "$gitEmail"
    Write-Success "Configured git user.email: $gitEmail"
} else {
    Write-Info "Git Email: $gitEmail"
}

# 4. Active Branch
$branch = (git branch --show-current) 2>$null
if ([string]::IsNullOrWhiteSpace($branch)) { $branch = "main" }

# 5. Remote Configuration
$remoteUrl = (git remote get-url origin) 2>$null
if ([string]::IsNullOrWhiteSpace($remoteUrl)) {
    Write-Header "STEP 2/3: CONFIGURE GITHUB REPOSITORY & AUTHENTICATION"
    Write-Host "Enter your GitHub Repository URL or Repository Name:" -ForegroundColor Yellow
    Write-Host "Examples: 'vapt-ai-platform' OR 'https://github.com/$gitUser/vapt-ai-platform.git'" -ForegroundColor DarkGray
    $repoInput = Read-Host "Repository Name or URL"
    
    while ([string]::IsNullOrWhiteSpace($repoInput)) {
        $repoInput = Read-Host "Repository input cannot be empty. Enter Repository Name or URL"
    }

    if ($repoInput -match '^https?://') {
        $baseUrl = $repoInput
    } else {
        $baseUrl = "https://github.com/$gitUser/$repoInput.git"
    }

    $useToken = Read-Host "`nUse GitHub Personal Access Token (PAT) for automated passwordless push? (Y/N, default Y)"
    if ([string]::IsNullOrWhiteSpace($useToken) -or $useToken -match '^[Yy]') {
        Write-Host "Tip: In GitHub -> Settings -> Developer Settings -> Personal Access Tokens -> Generate token (check 'repo' scope)" -ForegroundColor DarkGray
        $token = Read-Host "Enter your GitHub Personal Access Token (PAT)"
        if (-not [string]::IsNullOrWhiteSpace($token)) {
            $cleanBase = $baseUrl -replace '^https://', ''
            $finalRemote = "https://$($gitUser):$($token)@$cleanBase"
            git remote add origin "$finalRemote"
            Write-Success "Remote 'origin' configured with token authentication."
        } else {
            git remote add origin "$baseUrl"
            Write-Success "Remote 'origin' set to: $baseUrl"
        }
    } else {
        git remote add origin "$baseUrl"
        Write-Success "Remote 'origin' set to: $baseUrl"
    }
} else {
    Write-Info "Remote Origin: $remoteUrl"
    Write-Info "Active Branch: $branch"
}

# 6. Check Git Status
Write-Header "STEP 3/3: INSPECTING CHANGES"
$status = git status --short
if ([string]::IsNullOrWhiteSpace($status)) {
    Write-Info "No uncommitted file changes found in workspace."
    $pushLocal = Read-Host "Do you want to push existing local commits to GitHub? (Y/N)"
    if ($pushLocal -match '^[Yy]') {
        Write-Info "Pushing to origin $branch..."
        git push -u origin "$branch"
        Write-Success "Push complete."
    }
    Read-Host "`nPress Enter to exit"
    exit 0
}

Write-Host "$status`n" -ForegroundColor Yellow
$changeCount = ($status -split "`n").Count
Write-Info "Total changed/new files: $changeCount"

# 7. Commit Message
$commitMsg = $Message
if ([string]::IsNullOrWhiteSpace($commitMsg)) {
    $defaultMsg = "Automated update: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Write-Host "`nEnter commit message (Press Enter for default: '$defaultMsg'):" -ForegroundColor White
    $inputMsg = Read-Host "Commit Message"
    $commitMsg = if ([string]::IsNullOrWhiteSpace($inputMsg)) { $defaultMsg } else { $inputMsg }
}

# 8. Confirmation
Write-Header "CONFIRMATION"
Write-Host "  Target Branch  : $branch" -ForegroundColor White
Write-Host "  Commit Message : $commitMsg" -ForegroundColor White
Write-Host "  Files Changed  : $changeCount" -ForegroundColor White
Write-Host "================================================================" -ForegroundColor Cyan

if (-not $AutoConfirm) {
    $confirm = Read-Host "`n>>> Proceed and push to GitHub now? (Y/N)"
    if ($confirm -notmatch '^[Yy]') {
        Write-Warn "Operation cancelled by user. No files were modified or pushed."
        Read-Host "Press Enter to exit"
        exit 0
    }
}

# 9. Commit & Push
Write-Info "Staging all files (git add -A)..."
git add -A

Write-Info "Committing changes..."
git commit -m "$commitMsg"

Write-Info "Pushing to GitHub (origin $branch)..."
git push -u origin "$branch"

if ($LASTEXITCODE -eq 0) {
    Write-Host "`n"
    Write-Success "================================================================"
    Write-Success "  PROJECT SUCCESSFULLY COMMITTED AND PUSHED TO GITHUB!          "
    Write-Success "================================================================"
} else {
    Write-Host "`n"
    Write-Err "================================================================"
    Write-Err "  Push failed. Check the error output above.                    "
    Write-Err "  If your GitHub repo has initial files (like README/license), "
    Write-Err "  run: git pull origin $branch --rebase                         "
    Write-Err "================================================================"
}

Read-Host "`nPress Enter to exit"
