"""检查所有item_code前缀"""
import json

with open('C:/Users/常远芃/WorkBuddy/20260321162800/interview_data.json', 'r', encoding='utf-8') as f:
    data = json.load(f)

# 提取所有前缀
prefixes = set()
for item in data:
    item_code = item.get('ID', '')
    prefix = '-'.join(item_code.split('-')[:2])  # 取前两段
    prefixes.add(prefix)

print(f'所有item_code前缀: {sorted(prefixes)}')

# 统计每个前缀的数量
for prefix in sorted(prefixes):
    count = sum(1 for item in data if item.get('ID', '').startswith(prefix))
    print(f'  {prefix}: {count} 条')
