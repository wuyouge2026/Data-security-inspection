import os

root = 'C:/WorkBuddy/dsra_software/data'
for dirpath, dirnames, filenames in os.walk(root):
    print(f"\nDir: {dirpath}")
    for f in filenames:
        fpath = os.path.join(dirpath, f)
        size = os.path.getsize(fpath)
        print(f"  {f}: {size} bytes")
