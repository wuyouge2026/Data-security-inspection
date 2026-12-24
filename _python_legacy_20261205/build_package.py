# -*- coding: utf-8 -*-
"""
数据安全风险评估软件 - PyInstaller 打包脚本
用于将 Python 项目打包为 Windows 可执行文件
"""

import os
import sys
import shutil
import subprocess
from pathlib import Path

# 项目根目录
ROOT_DIR = Path(__file__).parent
DIST_DIR = ROOT_DIR / "dist"
BUILD_DIR = ROOT_DIR / "build"
SPEC_FILE = ROOT_DIR / "dsra.spec"

def check_pyinstaller():
    """检查 PyInstaller 是否已安装"""
    try:
        import PyInstaller
        print(f"✓ PyInstaller 已安装: {PyInstaller.__version__}")
        return True
    except ImportError:
        print("✗ PyInstaller 未安装，正在安装...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])
        print("✓ PyInstaller 安装完成")
        return True

def clean_build_files():
    """清理旧的构建文件"""
    print("\n清理旧的构建文件...")
    for dir_path in [DIST_DIR, BUILD_DIR]:
        if dir_path.exists():
            shutil.rmtree(dir_path)
            print(f"  已删除: {dir_path}")
    
    if SPEC_FILE.exists():
        SPEC_FILE.unlink()
        print(f"  已删除: {SPEC_FILE}")

def generate_spec_file():
    """生成 PyInstaller spec 文件（仅在仓库中 dsra.spec 缺失时作为兑底使用）"""
    # 收集所有需要包含的数据文件
    data_files = []
    
    # UI 目录
    ui_dir = ROOT_DIR / "ui"
    if ui_dir.exists():
        data_files.append(("ui", "ui"))
    
    # assets 目录
    assets_dir = ROOT_DIR / "assets"
    if assets_dir.exists():
        data_files.append(("assets", "assets"))
    
    # 报告模板
    template_file = ROOT_DIR / "network_data_security_risk_assessment_template.docx"
    if template_file.exists():
        data_files.append(("network_data_security_risk_assessment_template.docx", "."))
    
    # 默认访谈评估项数据（使用完整版 160 条）
    interview_items_file = ROOT_DIR / "interview_items_from_markdown.json"
    if interview_items_file.exists():
        data_files.append(("interview_items_from_markdown.json", "."))
    
    # 生成 spec 内容
    spec_content = f'''# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas={data_files},
    hiddenimports=[
        'PyQt6',
        'PyQt6.QtCore',
        'PyQt6.QtGui',
        'PyQt6.QtWidgets',
        'sqlite3',
        'hashlib',
        'bcrypt',
        'Crypto',
        'Crypto.Cipher',
        'Crypto.Cipher.AES',
        'reportlab',
        'reportlab.lib',
        'reportlab.pdfgen',
        'matplotlib',
        'matplotlib.pyplot',
        'docx',
        'openpyxl',
        'PIL',
        'ui',
        'ui.main_window',
        'ui.login_dialog',
        'ui.basic_info_widget',
        'ui.interview_widget',
        'ui.risk_identification_widget',
        'ui.risk_analysis_widget',
        'ui.risk_disposal_widget',
        'ui.report_generation_widget',
        'ui.system_config_dialog',
        'ui.interview_item_widget',
        'ui.data_asset_dialog',
    ],
    hookspath=[],
    hooksconfig={{}},
    runtime_hooks=[],
    excludes=[
        'tkinter',
        'email',
        'http',
        'pydoc',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='数据安全风险评估系统',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='assets/icon.ico' if os.path.exists('assets/icon.ico') else None,
)
'''
    
    with open(SPEC_FILE, 'w', encoding='utf-8') as f:
        f.write(spec_content)
    
    print(f"✓ Spec 文件已生成: {SPEC_FILE}")

def build_executable():
    """构建可执行文件"""
    print("\n开始打包...")
    print("=" * 60)
    
    try:
        # 使用 spec 文件进行打包
        cmd = [
            sys.executable, "-m", "PyInstaller",
            str(SPEC_FILE),
            "--clean",
            "--noconfirm",
        ]
        
        result = subprocess.run(cmd, cwd=str(ROOT_DIR), check=True)
        
        print("=" * 60)
        print("\n✓ 打包完成！")
        print(f"输出目录: {DIST_DIR}")
        
        # 检查输出
        exe_path = DIST_DIR / "数据安全风险评估系统.exe"
        if exe_path.exists():
            size_mb = exe_path.stat().st_size / (1024 * 1024)
            print(f"可执行文件: {exe_path}")
            print(f"文件大小: {size_mb:.2f} MB")
            return True
        else:
            print("✗ 未找到生成的可执行文件")
            return False
            
    except subprocess.CalledProcessError as e:
        print(f"\n✗ 打包失败: {e}")
        return False
    except Exception as e:
        print(f"\n✗ 打包过程出错: {e}")
        return False

def create_portable_package():
    """创建便携版安装包"""
    print("\n创建便携版安装包...")
    
    portable_dir = ROOT_DIR / "release" / "数据安全风险评估系统_便携版"
    
    if portable_dir.exists():
        shutil.rmtree(portable_dir)
    
    portable_dir.mkdir(parents=True)
    
    # 复制可执行文件
    exe_source = DIST_DIR / "数据安全风险评估系统.exe"
    if exe_source.exists():
        shutil.copy(exe_source, portable_dir)
        print("  ✓ 已复制可执行文件")
    
    # 创建数据目录
    data_dir = portable_dir / "data"
    data_dir.mkdir(exist_ok=True)
    
    # 创建导出目录
    export_dir = portable_dir / "exports"
    export_dir.mkdir(exist_ok=True)
    
    # 创建备份目录
    backup_dir = portable_dir / "backups"
    backup_dir.mkdir(exist_ok=True)
    
    # 创建说明文件
    readme_content = """# 数据安全风险评估系统 - 便携版

## 使用说明

1. 双击"数据安全风险评估系统.exe"启动软件
2. 默认管理员账号：admin / admin123
3. 所有数据保存在 data 目录下

## 目录结构

- data/ - 数据库文件目录
- exports/ - 报告导出文件目录
- backups/ - 数据库备份目录

## 注意事项

- 请勿删除 data 目录下的数据库文件
- 定期备份 data 目录以防数据丢失
- 首次启动可能需要几秒钟初始化

## 技术支持

如有问题，请联系技术支持。
"""
    
    with open(portable_dir / "使用说明.txt", 'w', encoding='utf-8') as f:
        f.write(readme_content)
    
    print("  ✓ 便携版安装包创建完成")
    print(f"  位置: {portable_dir}")
    
    return True

def check_disk_space(min_free_gb: float = 1.5):
    """检查工作区所在盘剩余空间（P3：曾因磁盘满导致构建失败）

    Args:
        min_free_gb: 最低剩余空间要求（GB）

    Returns:
        bool: 空间是否充足
    """
    import shutil as _shutil
    free_gb = _shutil.disk_usage(ROOT_DIR).free / (1024 ** 3)
    if free_gb < min_free_gb:
        print(f"✗ 磁盘剩余空间不足: {free_gb:.2f} GB（需至少 {min_free_gb} GB）")
        print("  主要可清理项：build/、dist/ 旧构建目录")
        return False
    print(f"✓ 磁盘剩余空间: {free_gb:.2f} GB")
    return True

def main():
    """主函数"""
    print("=" * 60)
    print("数据安全风险评估系统 - 打包工具")
    print("=" * 60)
    
    # 检查磁盘空间（P3 新增）
    if not check_disk_space():
        return False
    
    # 检查 PyInstaller
    if not check_pyinstaller():
        print("✗ PyInstaller 安装失败")
        return False
    
    # 清理旧文件
    clean_build_files()
    
    # P3：优先使用仓库中版本化管理的 dsra.spec；仅在缺失时重新生成兑底
    if SPEC_FILE.exists():
        print(f"\n使用版本化 spec 文件: {SPEC_FILE}")
    else:
        print("\n未找到 dsra.spec，重新生成兑底 spec...")
        generate_spec_file()
    
    # 构建可执行文件
    if not build_executable():
        return False
    
    # 创建便携版（失败不影响 exe 主产物）
    try:
        create_portable_package()
    except Exception as e:
        print(f"✗ 便携版创建失败（exe 主产物不受影响）: {e}")
    
    print("\n" + "=" * 60)
    print("✓ 所有打包任务完成！")
    print("=" * 60)
    
    return True

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
