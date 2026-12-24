@echo off
rem DSRA-Go 一键启动（数据目录：dsra-go/data/）
cd /d "%~dp0dsra-go"
if not exist build\bin\DSRA-Go.exe (
    echo [构建] 未找到可执行文件，正在构建...
    go build -tags "desktop,production" -o build\bin\DSRA-Go.exe .
    if errorlevel 1 (
        echo [错误] 构建失败，请检查 Go 环境
        pause
        exit /b 1
    )
)
echo [启动] 单机版数据安全风险评估软件（Go 版 2.0.0-dev）
echo [说明] 首次启动自动创建管理员 admin，随机初始密码见 data\initial_admin_password.txt
echo [说明] 首次登录须修改密码；连续 5 次登录失败将锁定 5 分钟
start "" build\bin\DSRA-Go.exe
