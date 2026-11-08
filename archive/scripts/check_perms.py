import os
import stat

db_path = 'C:/WorkBuddy/dsra_software/data/dsra.db'
print(f"DB Path: {db_path}")
print(f"Exists: {os.path.exists(db_path)}")

if os.path.exists(db_path):
    # 检查文件权限模式
    mode = os.stat(db_path).st_mode
    print(f"Mode: {oct(mode)}")
    print(f"Readable: {os.access(db_path, os.R_OK)}")
    print(f"Writable: {os.access(db_path, os.W_OK)}")

    # 尝试修改权限（如果是Windows的话）
    try:
        os.chmod(db_path, stat.S_IRUSR | stat.S_IWUSR)
        print("Permissions updated")
    except Exception as e:
        print(f"Cannot change permissions: {e}")
