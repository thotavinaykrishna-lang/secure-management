"""Role based portal: Citizen, Rescue Team, Field Officer, Administrator.

Served at /portal by secure_management.py. All permissions are enforced here, on the server.
"""

import base64
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import traceback
import urllib.parse
from http.cookies import CookieError, SimpleCookie

HERE = os.path.dirname(os.path.abspath(__file__))
ROLES = ("citizen", "rescue", "field", "admin")
SOS_TYPES = ("Flood / trapped by water", "Medical emergency", "Building damage", "Fire", "Landslide", "Other")
CATEGORIES = ("Floods", "Cyclones", "Heavy Rainfall", "Landslides", "Earthquakes", "Fires", "Road Blockages",
              "Storms", "Electricity Failures", "Building Damage", "Rescue Required", "Other Emergencies")
PRIORITIES = ("Critical", "High", "Medium", "Low")
# What a rescue team may do next, from each status.
RESCUE_STEPS = {
    "Assigned": ("Accepted", "Escalated"),
    "Accepted": ("Started", "Escalated"),
    "Started": ("On The Way", "Escalated"),
    "On The Way": ("Reached", "Escalated"),
    "Reached": ("Rescued", "Escalated"),
}
SESSION_SECONDS = 12 * 3600
MAX_PORTAL_BODY = 1_200_000
MAX_PHOTO = 600_000

_db = None          # function returning a database connection
_postgres = False
_hosted = False
_attempts, _lock = {}, threading.Lock()


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def query(sql, params=()):
    conn = _db()
    try:
        cur = conn.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        conn.commit()
        return rows
    finally:
        conn.close()


def one(sql, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


def audit(user, action, target, value=""):
    query("INSERT INTO audit_logs (timestamp, user_email, role, action, target, new_value, reason) VALUES (?,?,?,?,?,?,?)",
          (now(), user["mobile"] if user else "-", user["role"] if user else "-", action, target, value, ""))


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return salt.hex() + "$" + digest.hex()


def check_password(password, stored):
    salt = stored.split("$")[0]
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored)


def init(get_connection, postgres, hosted, admin_password):
    global _db, _postgres, _hosted
    _db, _postgres, _hosted = get_connection, postgres, hosted
    key = "SERIAL PRIMARY KEY" if postgres else "INTEGER PRIMARY KEY"
    real = "DOUBLE PRECISION" if postgres else "REAL"
    query(f"""CREATE TABLE IF NOT EXISTS p_users (id {key}, role TEXT, name TEXT, mobile TEXT UNIQUE, email TEXT,
          password TEXT, state TEXT, district TEXT, mandal TEXT, village TEXT, pincode TEXT, active INTEGER, created_at TEXT)""")
    query("CREATE TABLE IF NOT EXISTS p_sessions (token TEXT PRIMARY KEY, user_id INTEGER, expires " + real + ")")
    query(f"""CREATE TABLE IF NOT EXISTS p_sos (id {key}, citizen_id INTEGER, kind TEXT, description TEXT, priority TEXT,
          status TEXT, lat {real}, lng {real}, accuracy {real}, sharing INTEGER, rescue_id INTEGER, photo TEXT,
          created_at TEXT, updated_at TEXT, located_at TEXT)""")
    query(f"""CREATE TABLE IF NOT EXISTS p_sos_log (id {key}, sos_id INTEGER, at TEXT, by_name TEXT, status TEXT, note TEXT)""")
    query(f"""CREATE TABLE IF NOT EXISTS p_incidents (id {key}, reporter_id INTEGER, category TEXT, title TEXT,
          description TEXT, state TEXT, district TEXT, mandal TEXT, village TEXT, pincode TEXT, lat {real}, lng {real},
          photo TEXT, status TEXT, officer_id INTEGER, officer_notes TEXT, officer_lat {real}, officer_lng {real},
          officer_photo TEXT, duplicate_of INTEGER, created_at TEXT, updated_at TEXT)""")
    if admin_password and not one("SELECT id FROM p_users WHERE role = 'admin'"):
        query("""INSERT INTO p_users (role,name,mobile,password,active,created_at) VALUES ('admin','Administrator','admin',?,1,?)""",
              (hash_password(admin_password), now()))


# ---------- request helpers ----------

def token_of(handler):
    try:
        morsel = SimpleCookie(handler.headers.get("Cookie", "")).get("sm_session")
    except CookieError:
        return None
    return hashlib.sha256(morsel.value.encode()).hexdigest() if morsel else None


def session_user(handler):
    token = token_of(handler)
    if not token:
        return None
    return one("""SELECT u.* FROM p_sessions s JOIN p_users u ON u.id = s.user_id
               WHERE s.token = ? AND s.expires > ? AND u.active = 1""", (token, time.time()))


def client_ip(handler):
    return handler.headers.get("X-Forwarded-For", handler.client_address[0]).split(",")[-1].strip()


def limit(key, count, seconds):
    with _lock:
        t = time.time()
        if len(_attempts) > 5000:
            _attempts.clear()
        hits = [x for x in _attempts.get(key, []) if t - x < seconds]
        _attempts[key] = hits + [t]
    if len(hits) >= count:
        raise Problem(429, "Too many attempts. Wait a few minutes and try again.")


def text(body, name, maximum=100, required=False):
    value = str(body.get(name) or "").replace("\x00", "").strip()[:maximum]
    if required and not value:
        raise Problem(400, "Please fill: " + name)
    return value


def coordinates(body, required=False):
    lat, lng = body.get("lat"), body.get("lng")
    if lat is None or lng is None:
        if required:
            raise Problem(400, "GPS location is required")
        return None, None
    lat, lng = float(lat), float(lng)
    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        raise Problem(400, "Invalid GPS location")
    return lat, lng


def photo(body):
    value = body.get("photo")
    if not value:
        return None
    m = re.fullmatch(r"data:image/jpeg;base64,([A-Za-z0-9+/=]+)", str(value))
    if not m or len(value) > MAX_PHOTO or not base64.b64decode(m.group(1)).startswith(b"\xff\xd8\xff"):
        raise Problem(400, "Photo must be a JPEG under 450 KB")
    return value


def password_of(body, name="password"):
    value = str(body.get(name) or "")
    if not 8 <= len(value) <= 100:
        raise Problem(400, "Password needs at least 8 characters")
    return value


def mobile_of(body):
    value = text(body, "mobile", 10, True)
    if not re.fullmatch(r"[6-9]\d{9}", value):
        raise Problem(400, "Enter a 10 digit Indian mobile number")
    return value


def public_user(u):
    return {k: u.get(k) or "" for k in ("id", "role", "name", "mobile", "email", "state", "district", "mandal",
                                        "village", "pincode", "active")}


def need(user, *roles):
    if not user:
        raise Problem(401, "Please log in")
    if user["role"] not in roles:
        raise Problem(403, "Your role cannot do this")


def create_user(body, role):
    mobile = mobile_of(body)
    name = text(body, "name", 60, True)
    password = password_of(body)
    if one("SELECT id FROM p_users WHERE mobile = ?", (mobile,)):
        raise Problem(409, "This mobile number already has an account")
    query("""INSERT INTO p_users (role,name,mobile,email,password,state,district,mandal,village,pincode,active,created_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,1,?)""",
          (role, name, mobile, text(body, "email", 100), hash_password(password), text(body, "state", 60),
           text(body, "district", 60), text(body, "mandal", 60), text(body, "village", 60), text(body, "pincode", 6), now()))
    return one("SELECT * FROM p_users WHERE mobile = ?", (mobile,))


def start_session(user):
    token = secrets.token_urlsafe(32)
    query("DELETE FROM p_sessions WHERE expires < ?", (time.time(),))
    query("INSERT INTO p_sessions (token,user_id,expires) VALUES (?,?,?)",
          (hashlib.sha256(token.encode()).hexdigest(), user["id"], time.time() + SESSION_SECONDS))
    return "sm_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (token, SESSION_SECONDS, "; Secure" if _hosted else "")


def distance_m(a, b, c, d):
    x = math.radians(d - b) * math.cos(math.radians((a + c) / 2))
    return 6371000 * math.hypot(x, math.radians(c - a))


# ---------- SOS ----------

def sos_view(row, user, people):
    """Returns only what this user is allowed to see about one SOS."""
    out = {k: row[k] for k in ("id", "kind", "description", "priority", "status", "created_at", "updated_at")}
    out["has_photo"] = bool(row["photo"])
    out["log"] = query("SELECT at, by_name, status, note FROM p_sos_log WHERE sos_id = ? ORDER BY id", (row["id"],))
    finished = row["status"] in ("Rescued", "Closed")
    if user["role"] != "rescue" or not finished:
        out.update(lat=row["lat"], lng=row["lng"], accuracy=row["accuracy"], located_at=row["located_at"],
                   sharing=bool(row["sharing"]))
    citizen, team = people.get(row["citizen_id"]), people.get(row["rescue_id"])
    if citizen and (user["role"] != "rescue" or not finished):
        out["citizen"] = {"name": citizen["name"], "mobile": citizen["mobile"]}
    if team:
        out["rescue"] = {"id": team["id"], "name": team["name"], "mobile": team["mobile"]}
    if user["role"] == "rescue":
        out["next"] = RESCUE_STEPS.get(row["status"], ())
    return out


def get_sos(sos_id, user):
    row = one("SELECT * FROM p_sos WHERE id = ?", (sos_id,))
    mine = row and (user["role"] == "admin" or (user["role"] == "citizen" and row["citizen_id"] == user["id"])
                    or (user["role"] == "rescue" and row["rescue_id"] == user["id"]))
    if not mine:
        raise Problem(404, "SOS not found")
    return row


def set_status(sos_id, user, status, note=""):
    query("UPDATE p_sos SET status = ?, updated_at = ? WHERE id = ?", (status, now(), sos_id))
    if status in ("Rescued", "Closed"):
        query("UPDATE p_sos SET sharing = 0 WHERE id = ?", (sos_id,))
    query("INSERT INTO p_sos_log (sos_id,at,by_name,status,note) VALUES (?,?,?,?,?)",
          (sos_id, now(), user["name"], status, note))
    audit(user, "SOS_" + status.upper().replace(" ", "_"), "SOS:%s" % sos_id, note)


# ---------- incidents ----------

def incident_view(row, user, people):
    keys = ("id", "category", "title", "description", "state", "district", "mandal", "village", "pincode", "lat",
            "lng", "status", "created_at", "updated_at")
    out = {k: row[k] for k in keys}
    own = row["reporter_id"] == user["id"]
    staff = user["role"] == "admin" or (user["role"] == "field" and row["officer_id"] == user["id"])
    out["source"] = "Field Officer" if people.get(row["reporter_id"], {}).get("role") == "field" else "Public report"
    out["mine"] = own
    if staff or own:
        out.update(has_photo=bool(row["photo"]), officer_notes=row["officer_notes"])
    if staff:
        officer = people.get(row["officer_id"])
        reporter = people.get(row["reporter_id"])
        out.update(officer=officer["name"] if officer else "", officer_id=row["officer_id"],
                   reporter=reporter["name"] if reporter else "", officer_lat=row["officer_lat"],
                   officer_lng=row["officer_lng"], has_evidence=bool(row["officer_photo"]),
                   duplicate_of=row["duplicate_of"])
    return out


def possible_duplicate(category, lat, lng, pincode):
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for r in query("""SELECT id, lat, lng, pincode FROM p_incidents WHERE category = ? AND created_at > ?
                   AND status NOT IN ('Rejected','Duplicate') ORDER BY id""", (category, since)):
        if lat is not None and r["lat"] is not None:
            if distance_m(lat, lng, r["lat"], r["lng"]) < 500:
                return r["id"]
        elif pincode and r["pincode"] == pincode:
            return r["id"]
    return None


# ---------- routes ----------

def state_for(user):
    """Everything the logged in user's dashboard needs, filtered by role."""
    people = {u["id"]: u for u in query("SELECT id, role, name, mobile, active FROM p_users")}
    out = {"me": public_user(user), "time": now()}
    role = user["role"]
    if role == "citizen":
        sos = query("SELECT * FROM p_sos WHERE citizen_id = ? ORDER BY id DESC LIMIT 30", (user["id"],))
        inc = query("""SELECT * FROM p_incidents WHERE reporter_id = ? OR status IN ('Verified','Resolved')
                    ORDER BY id DESC LIMIT 100""", (user["id"],))
    elif role == "rescue":
        sos = query("SELECT * FROM p_sos WHERE rescue_id = ? ORDER BY id DESC LIMIT 50", (user["id"],))
        inc = query("""SELECT * FROM p_incidents WHERE status = 'Verified'
                    AND category IN ('Floods','Road Blockages','Landslides','Electricity Failures') ORDER BY id DESC LIMIT 100""")
    elif role == "field":
        sos = []
        inc = query("SELECT * FROM p_incidents WHERE officer_id = ? OR reporter_id = ? ORDER BY id DESC LIMIT 100",
                    (user["id"], user["id"]))
    else:
        sos = query("""SELECT * FROM p_sos ORDER BY CASE WHEN status IN ('Rescued','Closed') THEN 1 ELSE 0 END,
                    id DESC LIMIT 100""")
        inc = query("SELECT * FROM p_incidents ORDER BY id DESC LIMIT 100")
        out["users"] = [public_user(u) for u in query("SELECT * FROM p_users ORDER BY role, name")]
        out["audit"] = query("SELECT timestamp, user_email, role, action, target, new_value FROM audit_logs ORDER BY id DESC LIMIT 60")
    out["sos"] = [sos_view(r, user, people) for r in sos]
    out["incidents"] = [incident_view(r, user, people) for r in inc]
    return out


def route_get(path, user):
    if path == "me":
        return {"user": public_user(user) if user else None, "sosTypes": SOS_TYPES, "categories": CATEGORIES}
    need(user, *ROLES)
    if path == "state":
        return state_for(user)
    m = re.fullmatch(r"photo/(sos|incident|evidence)/(\d+)", path)
    if m:
        kind, item = m.group(1), int(m.group(2))
        if kind == "sos":
            row = get_sos(item, user)
            if user["role"] == "rescue" and row["status"] in ("Rescued", "Closed"):
                raise Problem(403, "This request is finished")
            return {"photo": row["photo"]}
        row = one("SELECT * FROM p_incidents WHERE id = ?", (item,))
        staff = row and (user["role"] == "admin" or (user["role"] == "field" and row["officer_id"] == user["id"]))
        if not row or not (staff or (kind == "incident" and row["reporter_id"] == user["id"])):
            raise Problem(404, "Photo not found")
        return {"photo": row["photo" if kind == "incident" else "officer_photo"]}
    raise Problem(404, "Not found")


def route_post(path, user, body, handler):
    """Returns (data, cookie or None)."""
    ip = client_ip(handler)
    if path == "register":
        limit("register:" + ip, 5, 600)
        if body.get("password") != body.get("confirm"):
            raise Problem(400, "Passwords do not match")
        new = create_user(body, "citizen")   # only citizens can register themselves
        audit(new, "REGISTER", "User:%s" % new["id"])
        return {"user": public_user(new)}, start_session(new)
    if path == "login":
        mobile, role = text(body, "mobile", 10, True), text(body, "role", 10, True)
        limit("login-ip:" + ip, 20, 600)
        limit("login:" + ip + mobile, 6, 600)
        found = one("SELECT * FROM p_users WHERE mobile = ?", (mobile,))
        # Citizens log in with the mobile number only. Staff still need a password.
        if not found or found["role"] != role or (role != "citizen" and not check_password(str(body.get("password") or "")[:100], found["password"])):
            raise Problem(401, "Wrong mobile number, password or role")
        if not found["active"]:
            raise Problem(403, "This account is suspended")
        audit(found, "LOGIN", "User:%s" % found["id"])
        return {"user": public_user(found)}, start_session(found)

    need(user, *ROLES)
    if path == "logout":
        query("DELETE FROM p_sessions WHERE token = ?", (token_of(handler),))
        return {}, "sm_session=; Path=/; Max-Age=0"
    limit("write:%s" % user["id"], 90, 60)

    if path == "profile":
        values = [text(body, "name", 60, True)] + [text(body, k, 100) for k in ("email", "state", "district", "mandal", "village")]
        query("UPDATE p_users SET name=?, email=?, state=?, district=?, mandal=?, village=?, pincode=? WHERE id=?",
              (*values, text(body, "pincode", 6), user["id"]))
        return {}, None
    if path == "password":
        if not check_password(str(body.get("old") or "")[:100], user["password"]):
            raise Problem(400, "Current password is wrong")
        query("UPDATE p_users SET password = ? WHERE id = ?", (hash_password(password_of(body)), user["id"]))
        query("DELETE FROM p_sessions WHERE user_id = ?", (user["id"],))
        return {}, start_session(user)

    if path == "sos":
        need(user, "citizen")
        if one("SELECT id FROM p_sos WHERE citizen_id = ? AND status NOT IN ('Rescued','Closed')", (user["id"],)):
            raise Problem(409, "You already have an open SOS. Track it below, or call 112.")
        kind = text(body, "kind", 60, True)
        if kind not in SOS_TYPES:
            raise Problem(400, "Unknown emergency type")
        lat, lng = coordinates(body, required=True)
        priority = "Critical" if kind in SOS_TYPES[:2] else "High"
        new_id = one("""INSERT INTO p_sos (citizen_id,kind,description,priority,status,lat,lng,accuracy,sharing,photo,
                     created_at,updated_at,located_at) VALUES (?,?,?,?,'Pending',?,?,?,1,?,?,?,?) RETURNING id""",
                     (user["id"], kind, text(body, "description", 500), priority, lat, lng,
                      float(body.get("accuracy") or 0), photo(body), now(), now(), now()))["id"]
        set_status(new_id, user, "Pending", "SOS sent")
        return {"id": new_id}, None

    m = re.fullmatch(r"sos/(\d+)/(location|stop|assign|status|priority|close)", path)
    if m:
        row, action = get_sos(int(m.group(1)), user), m.group(2)
        open_now = row["status"] not in ("Rescued", "Closed")
        if action in ("location", "stop"):
            need(user, "citizen")
            if not open_now:
                raise Problem(409, "This request is finished")
            if action == "stop":
                query("UPDATE p_sos SET sharing = 0 WHERE id = ?", (row["id"],))
            else:
                lat, lng = coordinates(body, required=True)
                query("UPDATE p_sos SET lat=?, lng=?, accuracy=?, sharing=1, located_at=? WHERE id=?",
                      (lat, lng, float(body.get("accuracy") or 0), now(), row["id"]))
        elif action == "assign":
            need(user, "admin")
            if row["status"] not in ("Pending", "Assigned", "Escalated"):
                raise Problem(409, "A team can be changed only before it accepts, or after escalation")
            team = one("SELECT * FROM p_users WHERE id=? AND role='rescue' AND active=1", (int(body.get("rescueId") or 0),))
            if not team:
                raise Problem(400, "Choose an active rescue team")
            query("UPDATE p_sos SET rescue_id = ? WHERE id = ?", (team["id"], row["id"]))
            set_status(row["id"], user, "Assigned", team["name"])
        elif action == "status":
            need(user, "rescue")
            status = text(body, "status", 20, True)
            if status not in RESCUE_STEPS.get(row["status"], ()):
                raise Problem(409, "That step is not possible now")
            note = text(body, "note", 300, required=status == "Escalated")
            set_status(row["id"], user, status, note)
        elif action == "priority":
            need(user, "admin")
            if body.get("priority") not in PRIORITIES:
                raise Problem(400, "Unknown priority")
            query("UPDATE p_sos SET priority = ? WHERE id = ?", (body["priority"], row["id"]))
            audit(user, "SOS_PRIORITY", "SOS:%s" % row["id"], body["priority"])
        else:
            need(user, "admin")
            if row["status"] not in ("Rescued", "Pending", "Escalated"):
                raise Problem(409, "A rescue is still in progress")
            set_status(row["id"], user, "Closed", text(body, "note", 300, required=row["status"] != "Rescued"))
        return {}, None

    if path == "incidents":
        need(user, "citizen", "field")
        limit("incident:%s" % user["id"], 8, 3600)
        category = text(body, "category", 40, True)
        if category not in CATEGORIES:
            raise Problem(400, "Unknown category")
        lat, lng = coordinates(body)
        pincode = text(body, "pincode", 6)
        if lat is None and not pincode:
            raise Problem(400, "Add a GPS location or a PIN code")
        officer = user["id"] if user["role"] == "field" else None
        new_id = one("""INSERT INTO p_incidents (reporter_id,category,title,description,state,district,mandal,village,pincode,
                     lat,lng,photo,status,officer_id,duplicate_of,created_at,updated_at)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id""",
                     (user["id"], category, text(body, "title", 120, True), text(body, "description", 1000),
                      text(body, "state", 60), text(body, "district", 60), text(body, "mandal", 60),
                      text(body, "village", 60), pincode, lat, lng, photo(body),
                      "Under Verification" if officer else "Pending", officer,
                      possible_duplicate(category, lat, lng, pincode), now(), now()))["id"]
        audit(user, "INCIDENT_SUBMIT", "Incident:%s" % new_id, category)
        return {"id": new_id}, None

    m = re.fullmatch(r"incidents/(\d+)/(assign|decide)", path)
    if m:
        row = one("SELECT * FROM p_incidents WHERE id = ?", (int(m.group(1)),))
        if not row or (user["role"] == "field" and row["officer_id"] != user["id"]):
            raise Problem(404, "Incident not found")
        if m.group(2) == "assign":
            need(user, "admin")
            officer = one("SELECT * FROM p_users WHERE id=? AND role='field' AND active=1", (int(body.get("officerId") or 0),))
            if not officer:
                raise Problem(400, "Choose an active field officer")
            query("UPDATE p_incidents SET officer_id=?, status='Under Verification', updated_at=? WHERE id=?",
                  (officer["id"], now(), row["id"]))
            audit(user, "INCIDENT_ASSIGN", "Incident:%s" % row["id"], officer["name"])
        else:
            need(user, "admin", "field")
            status = text(body, "status", 30, True)
            if status not in ("Verified", "Rejected", "Duplicate", "Resolved"):
                raise Problem(400, "Unknown decision")
            notes = text(body, "notes", 1000, True)
            query("UPDATE p_incidents SET status=?, officer_notes=?, updated_at=? WHERE id=?",
                  (status, notes, now(), row["id"]))
            if user["role"] == "field":
                lat, lng = coordinates(body)
                query("UPDATE p_incidents SET officer_lat=?, officer_lng=?, officer_photo=COALESCE(?, officer_photo) WHERE id=?",
                      (lat, lng, photo(body), row["id"]))
            audit(user, "INCIDENT_" + status.upper(), "Incident:%s" % row["id"], notes)
        return {}, None

    if path == "users":
        need(user, "admin")
        role = text(body, "role", 10, True)
        if role not in ("rescue", "field", "admin"):
            raise Problem(400, "Unknown role")
        new = create_user(body, role)
        audit(user, "USER_CREATE", "User:%s" % new["id"], role)
        return {}, None
    m = re.fullmatch(r"users/(\d+)/(active|reset)", path)
    if m:
        need(user, "admin")
        target = one("SELECT * FROM p_users WHERE id = ?", (int(m.group(1)),))
        if not target or target["id"] == user["id"]:
            raise Problem(400, "Choose another user")
        if m.group(2) == "active":
            query("UPDATE p_users SET active = ? WHERE id = ?", (1 if body.get("active") else 0, target["id"]))
            audit(user, "USER_REACTIVATE" if body.get("active") else "USER_SUSPEND", "User:%s" % target["id"])
        else:
            query("UPDATE p_users SET password = ? WHERE id = ?", (hash_password(password_of(body)), target["id"]))
            audit(user, "PASSWORD_RESET", "User:%s" % target["id"])
        query("DELETE FROM p_sessions WHERE user_id = ?", (target["id"],))
        return {}, None
    raise Problem(404, "Not found")


def reply(handler, status, content, mime="application/json", cookie=None):
    handler.send_response(status)
    handler.send_header("Content-Type", mime)
    handler.send_header("Content-Length", str(len(content)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    if cookie:
        handler.send_header("Set-Cookie", cookie)
    handler.end_headers()
    handler.wfile.write(content)


def handle(handler, method):
    path = urllib.parse.urlparse(handler.path).path
    try:
        if method == "GET" and path in ("/portal", "/portal/"):
            with open(os.path.join(HERE, "portal.html"), "rb") as f:
                return reply(handler, 200, f.read(), "text/html; charset=utf-8")
        if not path.startswith("/api/p/"):
            raise Problem(404, "Not found")
        name, user, cookie = path[len("/api/p/"):], session_user(handler), None
        if method == "GET":
            data = route_get(name, user)
        else:
            origin = handler.headers.get("Origin")
            if origin and urllib.parse.urlparse(origin).netloc != handler.headers.get("Host"):
                raise Problem(403, "Wrong origin")
            if not handler.headers.get("Content-Type", "").startswith("application/json"):
                raise Problem(403, "JSON only")
            size = int(handler.headers.get("Content-Length", 0))
            if not 0 <= size <= MAX_PORTAL_BODY:
                raise Problem(413, "Too large")
            body = json.loads(handler.rfile.read(size) or b"{}")
            if not isinstance(body, dict):
                raise Problem(400, "Invalid request")
            data, cookie = route_post(name, user, body, handler)
        reply(handler, 200, json.dumps(data).encode(), cookie=cookie)
    except Problem as p:
        handler.close_connection = True
        reply(handler, p.status, json.dumps({"error": p.message}).encode())
    except (ValueError, TypeError, OverflowError):
        handler.close_connection = True
        reply(handler, 400, b'{"error": "Invalid request"}')
    except Exception:
        traceback.print_exc()
        handler.close_connection = True
        reply(handler, 500, b'{"error": "Server error. Try again."}')
