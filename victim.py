import curl_cffi.requests as req

BASE = "https://127.0.0.1:8443"
SRC = "127.0.0.2"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
H = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}

s = req.Session()
r = s.get(BASE + "/login", impersonate="chrome", interface=SRC, headers=H,
          verify=False, timeout=20, allow_redirects=False)
print("/login ->", r.status_code)
for i in range(6):
    r = s.get(BASE + "/profile", impersonate="chrome", interface=SRC, headers=H,
              verify=False, timeout=20, allow_redirects=False)
    print("/profile ->", r.status_code)
print("\n[VICTIM COOKIE]", s.cookies.get("session"))
