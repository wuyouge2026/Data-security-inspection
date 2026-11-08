# -*- coding: utf-8 -*-
import os

# Get the db path
db_path = os.path.join(os.path.dirname(__file__), "data", "dsra.db")

print("CWD:", os.getcwd())
print("DB path:", db_path)
print("DB exists:", os.path.exists(db_path))
print("DB writeable:", os.access(db_path, os.W_OK))

# Try direct SQLite write test
import sqlite3
try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM interview_items")
    count = cursor.fetchone()[0]
    print(f"Current items: {count}")

    # Try to write
    cursor.execute("INSERT OR REPLACE INTO interview_items (item_code, major_category, sub_category, content, indicator) VALUES ('TEST-001', '测试', '测试', '测试内容', '测试指标')")
    conn.commit()
    print("Write test PASSED")

    # Rollback test
    cursor.execute("DELETE FROM interview_items WHERE item_code = 'TEST-001'")
    conn.commit()
    conn.close()
    print("Write test PASSED and rolled back")
except Exception as e:
    print(f"Write test FAILED: {e}")
    import traceback
    traceback.print_exc()
