import sqlite3
import sys
sys.path.insert(0, 'src')
from app import DATABASE

conn = sqlite3.connect(DATABASE)
cursor = conn.cursor()
cursor.execute('SELECT id, username FROM users LIMIT 5')
users = cursor.fetchall()
print('Users in database:')
for user in users:
    print(f'  ID: {user[0]}, Username: {user[1]}')

# Check if test1 exists
cursor.execute("SELECT id, profile_pic FROM users WHERE username = ?", ('test1',))
test1 = cursor.fetchone()
if test1:
    print(f'\ntest1: ID={test1[0]}, profile_pic={test1[1]}')
else:
    print('\ntest1 not found')

conn.close()
