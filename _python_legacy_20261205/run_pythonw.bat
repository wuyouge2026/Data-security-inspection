@echo off
chcp 65001 > nul
echo ========================================
echo 单机版数据安全风险评估软件（无控制台模式）
echo 整改 D3：pythonw 启动，避免 -WindowStyle Hidden
echo 或控制台窗口对 Qt 窗口的 SW_HIDE 注入问题
echo ========================================
echo.

where pythonw >nul 2>&1
if errorlevel 1 (
    echo 错误: 未检测到 pythonw，请确认 Python 已安装且在 PATH 中
    pause
    exit /b 1
)

start "" pythonw main.py
echo 程序已在后台启动（无控制台窗口）。
