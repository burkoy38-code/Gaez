#!/usr/bin/env python3
import os, json, sqlite3, mimetypes, hashlib, secrets
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
import urllib.request

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("GOLDPRO_DB", os.path.join(os.path.dirname(__file__), "goldpro.db"))
PUBLIC_DIR = os.path.join(os.path.dirname(__file__), "public")
PIN = os.environ.get("GOLDPRO_PIN", "").strip()
STORES = ("distributors", "openings", "transactions", "stocktakes")

def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}${h}"

def verify_password(pw, stored):
    salt, h = stored.split("$", 1)
    return secrets.compare_digest(hash_password(pw, salt), stored)

def init_db():
    conn = get_db()
    for s in STORES:
        conn.execute(f"CREATE TABLE IF NOT EXISTS {s} (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL)")
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        age TEXT,
        phone TEXT,
        country TEXT,
        city TEXT,
        area TEXT,
        location TEXT,
        activity TEXT,
        statement_name TEXT,
        email TEXT UNIQUE NOT NULL,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.commit()
    conn.close()

class Handler(BaseHTTPRequestHandler):
    def _send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-GoldPro-Pin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        if not PIN:
            return True
        return self.headers.get("X-GoldPro-Pin", "").strip() == PIN

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self):
        self._send_json(200, {"ok": True})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            if not self._authorized():
                return self._send_json(401, {"error": "Unauthorized"})
            return self._send_json(200, {"ok": True, "version": "5.1-sync"})

        if path.startswith("/api/store/"):
            if not self._authorized():
                return self._send_json(401, {"error": "Unauthorized"})
            store = path.split("/api/store/", 1)[1].strip("/")
            if store not in STORES:
                return self._send_json(404, {"error": "Unknown store"})
            conn = get_db()
            rows = conn.execute(f"SELECT id, data FROM {store} ORDER BY id ASC").fetchall()
            conn.close()
            items = []
            for r in rows:
                obj = json.loads(r["data"])
                obj["id"] = r["id"]
                items.append(obj)
            return self._send_json(200, {"items": items})

        # Static files
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        fpath = os.path.normpath(os.path.join(PUBLIC_DIR, rel))
        if not fpath.startswith(os.path.abspath(PUBLIC_DIR)) or not os.path.isfile(fpath):
            fpath = os.path.join(PUBLIC_DIR, "index.html")
        mime, _ = mimetypes.guess_type(fpath)
        with open(fpath, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        if os.path.basename(fpath) == "sw.js":
            self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = urlparse(self.path).path
        if not self._authorized():
            return self._send_json(401, {"error": "Unauthorized"})
        if path == "/api/register":
            p = self._read_json()
            req_fields = ("name", "age", "phone", "country", "city", "area", "activity", "email", "username", "password")
            if any(not str(p.get(k, "")).strip() for k in req_fields):
                return self._send_json(400, {"error": "جميع الحقول مطلوبة"})
            loc = f"{p['country'].strip()} - {p['city'].strip()} - {p['area'].strip()}"
            stmt = str(p.get("statementName", "")).strip() or f"بيان حساب: {p['name'].strip()} — {p['activity'].strip()} ({loc})"
            conn = get_db()
            try:
                cur = conn.execute(
                    "INSERT INTO users (name, age, phone, country, city, area, location, activity, statement_name, email, username, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (p["name"].strip(), str(p["age"]).strip(), p["phone"].strip(), p["country"].strip(), p["city"].strip(), p["area"].strip(),
                     loc, p["activity"].strip(), stmt, p["email"].strip().lower(), p["username"].strip(), hash_password(p["password"]))
                )
                uid = cur.lastrowid
                conn.commit()
            except sqlite3.IntegrityError:
                conn.close()
                return self._send_json(409, {"error": "اسم المستخدم أو البريد الإلكتروني مسجل مسبقاً"})
            conn.close()
            return self._send_json(201, {"user": {"id": uid, "name": p["name"].strip(), "username": p["username"].strip(), "email": p["email"].strip().lower(), "activity": p["activity"].strip(), "statementName": stmt}})

        if path == "/api/login":
            p = self._read_json()
            login = str(p.get("login", "")).strip()
            pw = str(p.get("password", ""))
            conn = get_db()
            row = conn.execute("SELECT * FROM users WHERE lower(username) = lower(?) OR lower(email) = lower(?)", (login, login)).fetchone()
            conn.close()
            if not row or not verify_password(pw, row["password_hash"]):
                return self._send_json(401, {"error": "اسم المستخدم أو كلمة المرور غير صحيحة"})
            return self._send_json(200, {"user": {"id": row["id"], "name": row["name"], "username": row["username"], "email": row["email"], "activity": row["activity"] or "", "statementName": row["statement_name"] or ""}})

        if path == "/api/ai":
            p = self._read_json()
            prov, key, prompt = p.get("provider", ""), p.get("apiKey", ""), p.get("prompt", "")
            if not prov or not key or not prompt:
                return self._send_json(400, {"error": "بيانات الذكاء الاصطناعي ناقصة"})
            try:
                if prov == "gemini":
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={key}"
                    req = urllib.request.Request(url, data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode(), headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=25) as resp:
                        d = json.loads(resp.read().decode())
                    return self._send_json(200, {"text": d.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "")})
                elif prov == "openai":
                    req = urllib.request.Request("https://api.openai.com/v1/chat/completions", data=json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}]}).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
                    with urllib.request.urlopen(req, timeout=25) as resp:
                        d = json.loads(resp.read().decode())
                    return self._send_json(200, {"text": d.get("choices", [{}])[0].get("message", {}).get("content", "")})
                elif prov == "claude":
                    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps({"model": "claude-3-5-sonnet-latest", "max_tokens": 1024, "messages": [{"role": "user", "content": prompt}]}).encode(), headers={"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"})
                    with urllib.request.urlopen(req, timeout=25) as resp:
                        d = json.loads(resp.read().decode())
                    return self._send_json(200, {"text": d.get("content", [{}])[0].get("text", "")})
            except Exception as ex:
                return self._send_json(502, {"error": str(ex)})
            return self._send_json(400, {"error": "مزود غير مدعوم"})

        if path == "/api/import":
            payload = self._read_json()
            conn = get_db()
            for s in STORES:
                for item in payload.get(s, []):
                    obj = dict(item)
                    obj.pop("id", None)
                    conn.execute(f"INSERT INTO {s} (data) VALUES (?)", (json.dumps(obj, ensure_ascii=False),))
            conn.commit()
            conn.close()
            return self._send_json(200, {"ok": True})
        if path.startswith("/api/store/"):
            store = path.split("/api/store/", 1)[1].strip("/")
            if store not in STORES:
                return self._send_json(404, {"error": "Unknown store"})
            obj = self._read_json()
            obj.pop("id", None)
            conn = get_db()
            cur = conn.execute(f"INSERT INTO {store} (data) VALUES (?)", (json.dumps(obj, ensure_ascii=False),))
            new_id = cur.lastrowid
            conn.commit()
            conn.close()
            return self._send_json(201, {"id": new_id})
        self._send_json(404, {"error": "Not found"})

    def do_PUT(self):
        path = urlparse(self.path).path
        if not self._authorized():
            return self._send_json(401, {"error": "Unauthorized"})
        if path.startswith("/api/store/"):
            parts = path.split("/api/store/", 1)[1].strip("/").split("/")
            if len(parts) == 2 and parts[0] in STORES and parts[1].isdigit():
                store, item_id = parts[0], int(parts[1])
                obj = self._read_json()
                obj["id"] = item_id
                conn = get_db()
                conn.execute(f"UPDATE {store} SET data = ? WHERE id = ?", (json.dumps(obj, ensure_ascii=False), item_id))
                conn.commit()
                conn.close()
                return self._send_json(200, {"ok": True})
        self._send_json(404, {"error": "Not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if not self._authorized():
            return self._send_json(401, {"error": "Unauthorized"})
        if path.startswith("/api/store/"):
            parts = path.split("/api/store/", 1)[1].strip("/").split("/")
            if len(parts) == 2 and parts[0] in STORES and parts[1].isdigit():
                store, item_id = parts[0], int(parts[1])
                conn = get_db()
                conn.execute(f"DELETE FROM {store} WHERE id = ?", (item_id,))
                conn.commit()
                conn.close()
                return self._send_json(200, {"ok": True})
        self._send_json(404, {"error": "Not found"})

if __name__ == "__main__":
    init_db()
    print(f"GoldPro Sync Server listening on http://0.0.0.0:{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
