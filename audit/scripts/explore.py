import requests, json, uuid

B = "http://127.0.0.1:3000"
s = requests.Session()


def show(t, r, body=True):
    print(f"\n### {t} -> {r.status_code} ({len(r.content)} o)")
    for h in ("Content-Type", "Set-Cookie", "Access-Control-Allow-Origin", "X-Frame-Options",
              "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options",
              "Referrer-Policy", "Server", "X-Powered-By"):
        if h in r.headers:
            print(f"  {h}: {r.headers[h]}")
    if body:
        print("  ", r.text[:300].replace("\n", " "))


show("GET /", s.get(B + "/"), False)
show("GET /api/SecurityQuestions/", s.get(B + "/api/SecurityQuestions/"))
show("GET /api/Products/", s.get(B + "/api/Products/"), False)
r = s.get(B + "/api/Challenges/")
print("\n### /api/Challenges/ ->", r.status_code, "n=", len(r.json().get("data", [])))

em = f"explore.{uuid.uuid4().hex[:8]}@example.com"
r = s.post(B + "/api/Users/", json={"email": em, "password": "Passw0rd!2026",
                                    "passwordRepeat": "Passw0rd!2026",
                                    "securityQuestion": {"id": 1, "answer": "test"}})
show("POST /api/Users/", r)
if r.status_code in (200, 201):
    print("   user id:", r.json().get("data", {}).get("id"))
r = s.post(B + "/rest/user/login", json={"email": em, "password": "Passw0rd!2026"})
show("POST /rest/user/login", r)
if r.status_code == 200:
    tok = r.json()["authentication"]["token"]
    bid = r.json()["authentication"]["bid"]
    print("   bid:", bid, "| token[:30]:", tok[:30])
    s.headers["Authorization"] = "Bearer " + tok
    show("GET /rest/user/whoami", s.get(B + "/rest/user/whoami"))
    show("GET /rest/basket/%d" % bid, s.get(B + f"/rest/basket/{bid}"))
    show("GET /api/Users/", s.get(B + "/api/Users/"))
    show("GET /api/Feedbacks/", s.get(B + "/api/Feedbacks/"), False)
    show("GET /api/Orders/", s.get(B + "/api/Orders/"), False)
show("GET /ftp/", s.get(B + "/ftp/"), False)
show("GET /metrics", s.get(B + "/metrics"), False)
show("GET /support/logs", s.get(B + "/support/logs"), False)
show("GET /robots.txt", s.get(B + "/robots.txt"))
show("GET /.well-known/security.txt", s.get(B + "/.well-known/security.txt"))
show("GET /api-docs", s.get(B + "/api-docs"), False)
show("GET /swagger", s.get(B + "/swagger"), False)
