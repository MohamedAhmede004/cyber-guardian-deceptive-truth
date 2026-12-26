# -*- coding: utf-8 -*-
"""
الجلسات وقاعدة البيانات (SQLite).

كل زائر يحصل تلقائيًا على جلسة مستقلة تسمى A وB وC بترتيب الدخول،
بلا عدد ثابت، وبأوامرها وخطورتها ونسخة بياناتها الخاصة. الجداول:
sessions, events, messages, data_copies, alerts, policies.
كل الاستعلامات بمعاملات (parameterized) — مدخلات المهاجم غير موثوقة.
"""
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone

from . import decoy, intent, risk_model

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'visitor',
    username TEXT NOT NULL DEFAULT 'guest',
    goal TEXT NOT NULL DEFAULT 'unknown',
    risk REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    device_state TEXT NOT NULL DEFAULT 'normal',
    source_session_id INTEGER,
    total_out_bytes INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    features TEXT NOT NULL DEFAULT '{}',
    cwd TEXT NOT NULL DEFAULT 'home',
    blocked_reason TEXT,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    type TEXT NOT NULL,
    detail TEXT NOT NULL,
    mitre TEXT,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    text TEXT NOT NULL,
    source TEXT,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS data_copies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    dataset TEXT NOT NULL,
    filename TEXT NOT NULL,
    row_key TEXT NOT NULL,
    row_name TEXT NOT NULL,
    field TEXT NOT NULL,
    original_value REAL NOT NULL,
    marked_value REAL NOT NULL,
    opened INTEGER NOT NULL DEFAULT 0,
    downloaded INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
);
"""

DEFAULT_POLICIES = [
    ("Block leaked-credential logins",
     "Force password reset when a leaked employee password is used."),
    ("Alert on salary-file access",
     "Notify IT whenever payroll files are opened outside HR."),
    ("Limit outbound transfers",
     "Cap cumulative outbound data per session and alert beyond it."),
    ("Require MFA for finance share",
     "Second factor before opening finance reports."),
]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def label_for(index):
    """0->A, 25->Z, 26->AA ... بلا حد لعدد الجلسات."""
    label = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        label = chr(65 + rem) + label
    return label


class Store:
    """كل حالة النظام: قاعدة البيانات + النموذج + القفل المؤقت وحد المعدل."""

    def __init__(self, db_path, threshold=None):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.model = risk_model.RiskModel()
        # الحد الافتراضي هو المختار على validation، لا رقم ثابت
        self.threshold = (self.model.chosen_threshold
                          if threshold is None else threshold)
        self.login_lockouts = {}   # (session_id, username) -> وقت انتهاء القفل
        self.admin_failures = []   # أوقات محاولات أدمن فاشلة
        self.admin_locked_until = 0
        self.rate = {}             # مفتاح -> [أوقات الطلبات]
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        with self.db() as conn:
            conn.executescript(SCHEMA)
            if conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0] == 0:
                conn.executemany(
                    "INSERT INTO policies (name, description) VALUES (?, ?)",
                    DEFAULT_POLICIES)

    def db(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ---------------------------------------------------------- جلسات
    def create_session(self):
        with self.lock, self.db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            token = secrets.token_urlsafe(24)
            cur = conn.execute(
                "INSERT INTO sessions (token, label, features, created_at,"
                " last_seen) VALUES (?, ?, ?, ?, ?)",
                (token, label_for(count),
                 json.dumps(risk_model.empty_features()), now(), now()))
            session_id = cur.lastrowid
        self.event(session_id, "session_start", "New visitor session")
        return self.get_session(session_id)

    def get_session(self, session_id):
        with self.db() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?",
                               (session_id,)).fetchone()
        return dict(row) if row else None

    def session_by_token(self, token):
        if not token:
            return None
        with self.db() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE token = ?",
                               (token,)).fetchone()
        return dict(row) if row else None

    def all_sessions(self):
        with self.db() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def update_session(self, session_id, **fields):
        if not fields:
            return
        fields["last_seen"] = now()
        cols = ", ".join(f"{k} = ?" for k in fields)
        with self.lock, self.db() as conn:
            conn.execute(f"UPDATE sessions SET {cols} WHERE id = ?",
                         (*fields.values(), session_id))

    def features(self, session_id):
        sess = self.get_session(session_id)
        feats = risk_model.empty_features()
        if sess:
            feats.update(json.loads(sess["features"] or "{}"))
        return feats

    def bump(self, session_id, feature, amount=1):
        feats = self.features(session_id)
        feats[feature] = feats.get(feature, 0) + amount
        self.update_session(session_id, features=json.dumps(feats))
        return feats

    def update_risk(self, session_id):
        risk = self.model.predict_risk(self.features(session_id))
        self.update_session(session_id, risk=risk)
        return risk

    # ---------------------------------------------------------- سجلات
    def event(self, session_id, type_, detail, mitre=None):
        with self.lock, self.db() as conn:
            conn.execute(
                "INSERT INTO events (session_id, type, detail, mitre, ts)"
                " VALUES (?, ?, ?, ?, ?)",
                (session_id, type_, detail, mitre, now()))

    def alert(self, session_id, level, message):
        with self.lock, self.db() as conn:
            conn.execute(
                "INSERT INTO alerts (session_id, level, message, ts)"
                " VALUES (?, ?, ?, ?)", (session_id, level, message, now()))

    def message(self, session_id, role, text, source=None):
        with self.lock, self.db() as conn:
            conn.execute(
                "INSERT INTO messages (session_id, role, text, source, ts)"
                " VALUES (?, ?, ?, ?, ?)",
                (session_id, role, text, source, now()))

    def events_for(self, session_id=None, type_=None, limit=200):
        query = ("SELECT e.*, s.label FROM events e"
                 " LEFT JOIN sessions s ON s.id = e.session_id WHERE 1=1")
        params = []
        if session_id is not None:
            query += " AND e.session_id = ?"
            params.append(session_id)
        if type_ is not None:
            query += " AND e.type = ?"
            params.append(type_)
        query += " ORDER BY e.id DESC LIMIT ?"
        params.append(limit)
        with self.db() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    def alerts_all(self, limit=100):
        with self.db() as conn:
            rows = conn.execute(
                "SELECT a.*, s.label FROM alerts a"
                " LEFT JOIN sessions s ON s.id = a.session_id"
                " ORDER BY a.id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def messages_for(self, session_id):
        with self.db() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE session_id = ? ORDER BY id",
                (session_id,)).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------- الطُعم والبصمة
    def ensure_decoy(self, session_id, goal):
        """
        يزرع ملف الطُعم المناسب للهدف في مجلد الجلسة (مرة واحدة لكل هدف)
        ويسجل بصمته داخليًا. يرجع dict فيه filename وcontent.
        """
        if goal not in decoy.DATASETS:
            return None
        with self.db() as conn:
            existing = conn.execute(
                "SELECT * FROM data_copies WHERE session_id = ?"
                " AND dataset = ?", (session_id, goal)).fetchall()
        if existing:
            filename, content = decoy.rebuild_copy(
                goal, [dict(r) for r in existing])
            return {"filename": filename, "content": content, "goal": goal}
        seed = f"session-{session_id}-{secrets.token_hex(8)}"
        filename, content, registry = decoy.build_decoy(goal, seed)
        with self.lock, self.db() as conn:
            conn.executemany(
                "INSERT INTO data_copies (session_id, dataset, filename,"
                " row_key, row_name, field, original_value, marked_value)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(session_id, r["dataset"], r["filename"], r["row_key"],
                  r["row_name"], r["field"], r["original_value"],
                  r["marked_value"]) for r in registry])
        self.event(session_id, "decoy_planted",
                   f"Decoy planted for goal '{goal}': {filename}")
        return {"filename": filename, "content": content, "goal": goal}

    def decoys_for(self, session_id):
        with self.db() as conn:
            rows = conn.execute(
                "SELECT dataset, filename, MAX(opened) AS opened,"
                " MAX(downloaded) AS downloaded, COUNT(DISTINCT row_key) AS rows_count"
                " FROM data_copies WHERE session_id = ?"
                " GROUP BY dataset, filename", (session_id,)).fetchall()
        return [dict(r) for r in rows]

    def decoy_by_filename(self, session_id, filename):
        for d in self.decoys_for(session_id):
            if d["filename"] == filename:
                return d
        return None

    def mark_decoy(self, session_id, dataset, opened=False, downloaded=False):
        col = "downloaded" if downloaded else "opened"
        with self.lock, self.db() as conn:
            conn.execute(
                f"UPDATE data_copies SET {col} = 1"
                " WHERE session_id = ? AND dataset = ?",
                (session_id, dataset))

    def registry_rows(self):
        with self.db() as conn:
            rows = conn.execute("SELECT * FROM data_copies").fetchall()
        return [dict(r) for r in rows]

    def fingerprints_for(self, session_id, limit=60):
        with self.db() as conn:
            rows = conn.execute(
                "SELECT * FROM data_copies WHERE session_id = ?"
                " ORDER BY id LIMIT ?", (session_id, limit)).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------- سياسات وإعادة ضبط
    def policies(self):
        with self.db() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM policies ORDER BY id").fetchall()]

    def add_policy(self, name, description):
        """يضيف Policy مقترحة مرة واحدة (من مصفوفة السيناريوهات مثلًا)."""
        with self.lock, self.db() as conn:
            exists = conn.execute(
                "SELECT COUNT(*) FROM policies WHERE name = ?",
                (name,)).fetchone()[0]
            if not exists:
                conn.execute(
                    "INSERT INTO policies (name, description) "
                    "VALUES (?, ?)", (name, description))
        return not exists

    def set_policy(self, policy_id, status):
        with self.lock, self.db() as conn:
            conn.execute("UPDATE policies SET status = ? WHERE id = ?",
                         (status, policy_id))

    def reset(self):
        with self.lock, self.db() as conn:
            for table in ("sessions", "events", "messages",
                          "data_copies", "alerts", "policies"):
                conn.execute(f"DELETE FROM {table}")
            conn.executemany(
                "INSERT INTO policies (name, description) VALUES (?, ?)",
                DEFAULT_POLICIES)
        self.login_lockouts.clear()
        self.admin_failures.clear()
        self.admin_locked_until = 0

    # ---------------------------------------------------------- حد المعدل
    def rate_ok(self, key, limit=120, window=60):
        """حد بسيط لعدد الطلبات لكل مفتاح خلال نافذة زمنية."""
        now_ts = time.time()
        hits = [t for t in self.rate.get(key, []) if now_ts - t < window]
        if len(hits) >= limit:
            self.rate[key] = hits
            return False
        hits.append(now_ts)
        self.rate[key] = hits
        return True
