import requests, sys
url='http://127.0.0.1:5000/darkweb/api/clear'
try:
    r=requests.post(url, json={})
    print('Status:', r.status_code)
    print('Response:', r.text)
except Exception as e:
    print('Error:', e)
    sys.exit(1)
