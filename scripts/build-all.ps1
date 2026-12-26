$ErrorActionPreference = 'Stop'

function Assert-CommandSucceeded([string]$StepName) {
    if ($LASTEXITCODE -ne 0) {
        throw "Build step failed ($StepName): exit code $LASTEXITCODE"
    }
}

New-Item -ItemType Directory -Force D:\DevTools\gopath, D:\DevTools\gocache, D:\DevTools\tmp, D:\misslsf\dist | Out-Null
$env:TEMP = 'D:\DevTools\tmp'
$env:TMP = 'D:\DevTools\tmp'
$env:GOROOT = 'D:\DevTools\go'
$env:GOPATH = 'D:\DevTools\gopath'
$env:GOMODCACHE = 'D:\DevTools\gopath\pkg\mod'
$env:GOCACHE = 'D:\DevTools\gocache'
$env:GOPROXY = 'https://goproxy.cn,https://mirrors.aliyun.com/goproxy/,direct'
$env:GOSUMDB = 'sum.golang.google.cn'
$env:GOWORK = 'off'
$env:JAVA_HOME = 'D:\DevTools\jdk17'
$env:ANDROID_HOME = 'D:\DevTools\android-sdk'
$env:ANDROID_SDK_ROOT = 'D:\DevTools\android-sdk'
$env:GRADLE_USER_HOME = 'D:\DevTools\gradle-home'
$env:GRADLE_OPTS = '-Djava.io.tmpdir=D:\DevTools\tmp -Djdk.net.unixdomain.tmpdir=D:\DevTools\tmp'
$env:JAVA_TOOL_OPTIONS = '-Djava.io.tmpdir=D:\DevTools\tmp -Djdk.net.unixdomain.tmpdir=D:\DevTools\tmp'

Write-Host '=== 1/5 Testing shared pkg ==='
Set-Location D:\misslsf\pkg
& D:\DevTools\go\bin\go.exe vet ./...
Assert-CommandSucceeded 'pkg go vet'
& D:\DevTools\go\bin\go.exe test -v ./...
Assert-CommandSucceeded 'pkg go test'

Write-Host '=== 2/5 Testing control-plane ==='
Set-Location D:\misslsf\control-plane
& D:\DevTools\go\bin\go.exe vet ./...
Assert-CommandSucceeded 'control-plane go vet'
& D:\DevTools\go\bin\go.exe test -v ./...
Assert-CommandSucceeded 'control-plane go test'

Write-Host '=== 3/5 Testing & cross-compiling node-agent (linux/amd64) ==='
Set-Location D:\misslsf\node-agent
& D:\DevTools\go\bin\go.exe vet ./...
Assert-CommandSucceeded 'node-agent go vet'
& D:\DevTools\go\bin\go.exe test -v ./...
Assert-CommandSucceeded 'node-agent go test'

# Always build into a clean empty directory so stale binaries can NEVER be hashed.
$agentOutDir = 'D:\misslsf\dist\linux-amd64'
if (Test-Path -LiteralPath $agentOutDir) {
    Remove-Item -Recurse -Force -LiteralPath $agentOutDir
}
New-Item -ItemType Directory -Force -Path $agentOutDir | Out-Null

$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
try {
    $agentBin = Join-Path $agentOutDir 'misslsf-agent'
    & D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o $agentBin ./cmd/misslsf-agent
    Assert-CommandSucceeded 'build misslsf-agent (linux/amd64)'
    if (-not (Test-Path -LiteralPath $agentBin)) { throw "Missing built artifact: $agentBin" }

    $helperBin = Join-Path $agentOutDir 'misslsf-wg-helper'
    & D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o $helperBin ./cmd/misslsf-wg-helper
    Assert-CommandSucceeded 'build misslsf-wg-helper (linux/amd64)'
    if (-not (Test-Path -LiteralPath $helperBin)) { throw "Missing built artifact: $helperBin" }

    foreach ($pair in @(@('misslsf-agent', 'agent.sha256'), @('misslsf-wg-helper', 'helper.sha256'))) {
        $targetPath = Join-Path $agentOutDir $pair[0]
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $targetPath).Hash.ToLower()
        [IO.File]::WriteAllText((Join-Path $agentOutDir $pair[1]), "$hash  $($pair[0])`n", [Text.UTF8Encoding]::new($false))
        Write-Host "  $($pair[0]) SHA256: $hash"
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}

Write-Host '=== 4/5 Building desktop offline-keygen ==='
$keygenOutDir = 'D:\misslsf\dist\offline-keygen'
if (Test-Path -LiteralPath $keygenOutDir) {
    Remove-Item -Recurse -Force -LiteralPath $keygenOutDir
}
New-Item -ItemType Directory -Force -Path $keygenOutDir | Out-Null
$keygenBin = Join-Path $keygenOutDir 'misslsf-keygen.exe'
Set-Location D:\misslsf\tools\offline-keygen
& D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o $keygenBin .
Assert-CommandSucceeded 'build offline-keygen'
if (-not (Test-Path -LiteralPath $keygenBin)) { throw "Missing built artifact: $keygenBin" }
Copy-Item -Force -LiteralPath $keygenBin -Destination 'D:\misslsf\dist\misslsf-keygen.exe'

Write-Host '=== 5/5 Testing & building Android APK ==='
Set-Location D:\misslsf\android
& D:\DevTools\gradle-8.9\bin\gradle.bat --no-daemon testDebugUnitTest assembleDebug assembleRelease
Assert-CommandSucceeded 'android gradle test & assemble'

foreach ($variant in 'debug', 'release') {
    $dir = Join-Path $PWD "app\build\outputs\apk\$variant"
    $metadata = Get-Content (Join-Path $dir 'output-metadata.json') -Raw | ConvertFrom-Json
    $version = $metadata.elements[0].versionName
    $apk = Join-Path $dir "app-$variant.apk"
    if (-not $version -or -not (Test-Path -LiteralPath $apk)) {
        throw "Missing Android $variant APK output at $apk"
    }
    $dest = "D:\misslsf\dist\misslsf-v$version-$variant.apk"
    Copy-Item -Force -LiteralPath $apk -Destination $dest
    $apkHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLower()
    Write-Host "  APK ($variant) v$version SHA256: $apkHash"
}
Write-Host '=== ALL BUILDS AND TESTS SUCCEEDED ==='
