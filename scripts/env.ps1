if (Test-Path 'D:\DevTools\env.ps1') {
    . 'D:\DevTools\env.ps1'
}
New-Item -ItemType Directory -Force D:\DevTools\gopath, D:\DevTools\gocache, D:\DevTools\tmp | Out-Null
$env:GOROOT = 'D:\DevTools\go'
$env:GOPATH = 'D:\DevTools\gopath'
$env:GOMODCACHE = 'D:\DevTools\gopath\pkg\mod'
$env:GOCACHE = 'D:\DevTools\gocache'
$env:GOPROXY = 'https://goproxy.cn,https://mirrors.aliyun.com/goproxy/,direct'
$env:GOSUMDB = 'sum.golang.google.cn'
$env:GOWORK = 'off'
$env:Path = "D:\DevTools\go\bin;D:\DevTools\gradle-8.9\bin;$env:Path"
