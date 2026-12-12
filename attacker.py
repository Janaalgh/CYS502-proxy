import sys
import ssl
import http.client

cookie = sys.argv[1]
SRC = "127.0.0.9"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

ctx = ssl._create_unverified_context()
c = http.client.HTTPSConnection("127.0.0.1", 8443, context=ctx,
                                source_address=(SRC, 0), timeout=20)
c.request("GET", "/grades", headers={"User-Agent": UA, "Cookie": "session=" + cookie})
r = c.getresponse()
body = r.read().decode(errors="ignore")
print("ATTACK status:", r.status)
if r.status == 403:
    print("BLOCKED:", body)
c.close()
