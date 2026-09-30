import requests
import sys
import os

sys.path.insert(0, os.path.join(os.getcwd(), 'backend'))
from auth import create_access_token

token = create_access_token({'sub': 'testuser', 'id': 'test-1', 'role': 'developer'})
payload = {
    'finding': {
        'title': 'SQL Injection in User Search',
        'agent': 'sqli',
        'cwe': 'CWE-89',
        'severity': 'high',
        'evidence': {'code_snippet': "cursor.execute('SELECT * FROM users WHERE name = ' + name)"}
    },
    'prompt': 'Suggest a secure code fix',
    'history': []
}
r = requests.post('http://127.0.0.1:8000/api/module2/chat', json=payload, headers={'Authorization': f'Bearer {token}'})
print('Chat API Status:', r.status_code)
print('Reply snippet:\n', r.json()['response'][:300].encode('ascii', errors='replace').decode('ascii'))
