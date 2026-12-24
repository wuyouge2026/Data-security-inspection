@echo off
rem DSRA-Go 一键启动（数据目录：dsra-go/data/）
rem 修复 P2：UTF-8 提示在 cp936 控制台乱码（chcp 65001）；cd 失败即中止
chcp 65001 >nul
cd /d "%~dp0dsra-go"
if errorlevel 1 (
    echo [错误] 进入 dsra-go 目录失败
    pause
    exit /b 1
)
if not exist build\bin\DSRA-Go.exe (
    if not exist frontend\dist\index.html (
        echo [错误] frontend\dist 不存在（go:embed 要求）——请先执行：
        echo         cd frontend ^&^& npm install ^&^& npm run build ^&^& cd ..
        pause
        exit /b 1
    )
    echo [构建] 未找到可执行文件，正在构建...
    go build -tags "desktop,production" -o build\bin\DSRA-Go.exe .
    if errorlevel 1 (
        echo [错误] 构建失败，请检查 Go 环境（及 frontend/dist 是否已构建）
        pause
        exit /b 1
    )
)
echo [启动] 单机版数据安全风险评估软件（Go 版 2.0.0-dev）
echo [说明] 首次启动自动创建管理员 admin，随机初始密码见 data\initial_admin_password.txt
echo [说明] 首次登录须修改密码；连续 5 次登录失败将锁定 5 分钟
start "" build\bin\DSRA-Go.exe
