$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force D:\DevTools\gopath, D:\DevTools\gocache, D:\DevTools\tmp, D:\misslsf\dist\linux-amd64 | Out-Null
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
& D:\DevTools\go\bin\go.exe test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 2/5 Testing control-plane (A01-A22) ==='
Set-Location D:\misslsf\control-plane
& D:\DevTools\go\bin\go.exe test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 3/5 Testing & cross-compiling node-agent (linux/amd64) ==='
Set-Location D:\misslsf\node-agent
& D:\DevTools\go\bin\go.exe test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
& D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o D:\misslsf\dist\linux-amd64\misslsf-agent ./cmd/misslsf-agent
& D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o D:\misslsf\dist\linux-amd64\misslsf-wg-helper ./cmd/misslsf-wg-helper
foreach ($pair in @(@('misslsf-agent', 'agent.sha256'), @('misslsf-wg-helper', 'helper.sha256'))) {
    $hash = (Get-FileHash -Algorithm SHA256 "D:\misslsf\dist\linux-amd64\$($pair[0])").Hash.ToLower()
    [IO.File]::WriteAllText("D:\misslsf\dist\linux-amd64\$($pair[1])", "$hash  $($pair[0])`n")
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue

Write-Host '=== 4/5 Building desktop offline-keygen ==='
Set-Location D:\misslsf\tools\offline-keygen
& D:\DevTools\go\bin\go.exe build -trimpath -ldflags='-s -w' -o D:\misslsf\dist\misslsf-keygen.exe .

Write-Host '=== 5/5 Testing & building Android APK ==='
Set-Location D:\misslsf\android
& D:\DevTools\gradle-8.9\bin\gradle.bat --no-daemon testDebugUnitTest assembleDebug assembleRelease
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

foreach ($variant in 'debug', 'release') {
    $dir = Join-Path $PWD "app\build\outputs\apk\$variant"
    $metadata = Get-Content (Join-Path $dir 'output-metadata.json') -Raw | ConvertFrom-Json
    $version = $metadata.elements[0].versionName
    $apk = Join-Path $dir "app-$variant.apk"
    if ($version -and (Test-Path -LiteralPath $apk)) {
        Copy-Item -Force -LiteralPath $apk -Destination "D:\misslsf\dist\misslsf-v$version-$variant.apk"
    }
}
Write-Host '=== ALL BUILDS AND TESTS SUCCEEDED ==='
