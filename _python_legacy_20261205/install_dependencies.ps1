# 单机版数据安全风险评估软件 - 依赖包安装脚本
# 使用方法：在PowerShell中运行：.\install_dependencies.ps1

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  单机版数据安全风险评估软件" -ForegroundColor Cyan
Write-Host "  依赖包安装脚本" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 检查Python版本
Write-Host "正在检查Python版本..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "Python版本: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "错误: 未找到Python，请先安装Python 3.7或更高版本" -ForegroundColor Red
    Write-Host "下载地址: https://www.python.org/downloads/" -ForegroundColor Yellow
    pause
    exit 1
}

# 检查pip
Write-Host "正在检查pip..." -ForegroundColor Yellow
try {
    $pipVersion = pip --version 2>&1
    Write-Host "pip版本: $pipVersion" -ForegroundColor Green
} catch {
    Write-Host "错误: pip未安装或不可用" -ForegroundColor Red
    pause
    exit 1
}

Write-Host ""
Write-Host "开始安装依赖包..." -ForegroundColor Yellow
Write-Host ""

# 依赖包列表
$packages = @(
    "PyQt6>=6.5.0",
    "bcrypt>=4.0.0",
    "pycryptodome>=3.18.0",
    "reportlab>=3.6.12",
    "matplotlib>=3.7.0",
    "python-docx>=0.8.11",
    "openpyxl>=3.1.0",
    "pillow>=10.0.0"
)

# 安装依赖包
$installed = 0
$failed = 0

foreach ($package in $packages) {
    Write-Host "正在安装 $package ..." -ForegroundColor Cyan
    try {
        pip install $package -i https://pypi.tuna.tsinghua.edu.cn/simple
        Write-Host "✓ $package 安装成功" -ForegroundColor Green
        $installed++
    } catch {
        Write-Host "✗ $package 安装失败" -ForegroundColor Red
        $failed++
    }
    Write-Host ""
}

# 显示安装结果
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  安装完成" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "成功安装: $installed 个包" -ForegroundColor Green
if ($failed -gt 0) {
    Write-Host "安装失败: $failed 个包" -ForegroundColor Red
}
Write-Host ""

if ($failed -eq 0) {
    Write-Host "所有依赖包安装成功！" -ForegroundColor Green
    Write-Host ""
    Write-Host "现在可以运行程序了：" -ForegroundColor Yellow
    Write-Host "  方法1: 双击 run.bat" -ForegroundColor White
    Write-Host "  方法2: 在命令行运行: python main.py" -ForegroundColor White
    Write-Host ""
} else {
    Write-Host "部分依赖包安装失败，请检查网络连接或手动安装失败的包" -ForegroundColor Yellow
    Write-Host ""
}

pause
