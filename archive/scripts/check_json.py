"""检查JSON数据"""
import json

with open('C:/Users/常远芃/WorkBuddy/20260321162800/interview_data.json', 'r', encoding='utf-8') as f:
    data = json.load(f)

print(f'总记录数: {len(data)}')
print('\n前5条记录:')
for i, d in enumerate(data[:5], 1):
    print(f'{i}. ID={d.get("ID")}, 大项={d.get("评估大项")}, 分项={d.get("评估分项")}')
