import os
import re

root = 'C:/WorkBuddy/dsra_software'
for dirpath, dirnames, filenames in os.walk(root):
    for f in filenames:
        if f.endswith('.py'):
            fpath = os.path.join(dirpath, f)
            try:
                with open(fpath, 'r', encoding='utf-8') as file:
                    content = file.read()
                    if 'Role' in content or 'Permission' in content:
                        print(f"\n{fpath}")
                        for i, line in enumerate(content.split('\n'), 1):
                            if 'Role' in line or 'Permission' in line:
                                print(f"  {i}: {line.strip()}")
            except:
                pass
