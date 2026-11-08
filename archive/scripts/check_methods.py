"""检查 InterviewWidget 的方法"""
import inspect
from ui.interview_widget import InterviewWidget

# 检查方法是否存在
methods_to_check = [
    '_add_interview_assessment_tab',
    '_load_projects',
    '_load_major_categories',
    '_load_assessment_items',
]

for method_name in methods_to_check:
    if hasattr(InterviewWidget, method_name):
        print(f"[OK] {method_name} exists")
    else:
        print(f"[ERROR] {method_name} does NOT exist")
