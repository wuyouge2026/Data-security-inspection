"""提取方法源码"""
import inspect
from ui.interview_widget import InterviewWidget

# 提取方法
methods = [
    '_load_projects',
    '_load_major_categories',
]

for method_name in methods:
    try:
        src = inspect.getsource(getattr(InterviewWidget, method_name))
        print(f"\n{'='*60}")
        print(f"Method: {method_name}")
        print(f"{'='*60}")
        print(src)
        print()
    except Exception as e:
        print(f"Error getting {method_name}: {e}")
