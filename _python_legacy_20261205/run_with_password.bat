@echo off
chcp 65001 > nul
echo ========================================
echo 单机版数据安全风险评估软件
echo 版本: 1.1.0
echo ========================================
echo.

echo [1/3] 检查Python环境...
python --version >nul 2>&1
if errorlevel 1 (
    echo 错误: 未检测到Python，请先安装Python 3.9或更高版本
    pause
    exit /b 1
)
echo Python环境检查通过
echo.

echo [2/3] 检查依赖包...
pip show PyQt6 >nul 2>&1
if errorlevel 1 (
    echo 正在安装依赖包...
    pip install -r requirements.txt
    if errorlevel 1 (
        echo 错误: 依赖包安装失败
        pause
        exit /b 1
    )
)
echo 依赖包检查通过
echo.

echo [3/3] 启动程序...
rem 整改 R16：移除无人读取的 DSRA_ADMIN_PASSWORD 死配置
python main.py
if errorlevel 1 (
    echo.
    echo 程序运行出错，请检查错误信息
    pause
)
