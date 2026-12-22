import urllib.request, urllib.parse, urllib.error, re, time
from app import create_app
from app import ratelimit
import flask_login

app = create_app()
UA = "RedTeamVerify"
BASE = "http://127.0.0.1:5000"
with app.test_request_context(headers={"User-Agent": UA}, environ_base={"REMOTE_ADDR": "127.0.0.1"}):
    ident = flask_login.utils._create_identifier()
s = app.session_interface.get_signing_serializer(app)

class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

def req(path, cookie=None, data=None, jar=None):
    handlers = [NR]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    op = urllib.request.build_opener(*handlers)
    r = urllib.request.Request(BASE + path, headers={"User-Agent": UA},
                               data=urllib.parse.urlencode(data).encode() if data else None)
    if cookie: r.add_header("Cookie", "session=" + cookie)
    try:
        resp = op.open(r); return resp.getcode(), resp.headers.get("Location"), resp.read().decode("utf-8","replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location"), e.read().decode("utf-8","replace")

print("=== 1) SESSION FORGERY (attacker has the key, not the DB) ===")
c = s.dumps({"_user_id": "2", "_fresh": False, "_id": ident})               # no pwfp
print("  forged admin, no pwfp      -> /admin/ :", req("/admin/", c)[0], "(302=rejected->login)")
c2 = s.dumps({"_user_id": "2", "_fresh": False, "_id": ident, "pwfp": "deadbeef"*3})
print("  forged admin, fake pwfp    -> /admin/ :", req("/admin/", c2)[0], "(302=rejected->login)")

print("=== 2) DEBUG / RCE (cart poison -> crash) ===")
pz = s.dumps({"cart": {"1": [1, 2]}, "_id": ident})
code, _, body = req("/cart/", pz)
dbg = ("Werkzeug" in body) or ("Traceback (most recent call last)" in body) or ("interactive python shell" in body.lower())
print(f"  cart poison -> /cart/ : {code}   debugger_exposed = {dbg}")

print("=== 3) OPEN REDIRECT (login then next=/\\evil.com) ===")
import http.cookiejar
for payload, labelp in [("%2F%5Cevil.com", "/\\evil.com"), ("%2F%2Fevil.com", "//evil.com")]:
    jar = http.cookiejar.CookieJar()
    _,_,page = req("/auth/login", jar=jar)
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    code, loc, _ = req("/auth/login?next=" + payload, data={"csrf_token": tok, "email": "user@test.com", "password": "TestPass123456"}, jar=jar)
    print(f"  next={labelp:12} -> {code}  Location: {loc}")

print("=== 4) USER-ENUM TIMING ===")
def timed(email):
    ratelimit.reset_all()
    import http.cookiejar as cj
    jar = cj.CookieJar()
    _,_,page = req("/auth/login", jar=jar)
    tok = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    t0 = time.perf_counter()
    req("/auth/login", data={"csrf_token": tok, "email": email, "password": "WrongPass_xx"}, jar=jar)
    return (time.perf_counter()-t0)*1000
ex = [timed("user@test.com") for _ in range(3)]
ab = [timed("ghost_%d@test.com" % i) for i in range(3)]
print("  EXISTS avg %.0f ms   | ABSENT avg %.0f ms" % (sum(ex)/3, sum(ab)/3))
