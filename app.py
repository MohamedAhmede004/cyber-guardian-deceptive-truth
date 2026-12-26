# -*- coding: utf-8 -*-
"""
Cyber Guardian — الحقيقة المزيفة (نسخة الـcmd).

هذا الملف للمسارات فقط؛ كل المنطق في core/:
  sessions.py   الجلسات وقاعدة البيانات
  terminal.py   الـcmd الوهمي (لا ينفذ شيئًا حقيقيًا)
  intent.py     استنتاج الهدف وموظف الـIT (Ollama + قواعد)
  decoy.py      الشركة الوهمية وملفات الطُعم
  fingerprint.py البصمة الموزعة وكشف مصدر التسريب
  risk_model.py Logistic Regression ومقاييسه
  prevention.py قرار المنع من الكود
  report.py     التقرير القابل للتنزيل

يعمل أوفلاين على 127.0.0.1 فقط. الأسرار في .env (لا يُرفع على GitHub).
"""
import hashlib
import hmac
import json
import os
import secrets
import time

from flask import (Flask, abort, jsonify, make_response, redirect,
                   render_template, request)
from werkzeug.security import check_password_hash, generate_password_hash

from core import decoy, fingerprint, intent, report, terminal, twin
from core.sessions import Store

BASE = os.path.dirname(os.path.abspath(__file__))
# قيم منشورة/افتراضية مرفوضة دائمًا: لا تُستخدم أبدًا كمفتاح أو كلمة سر
KNOWN_DEFAULT_SECRETS = {
    "dev-only-change-me", "change-this-to-a-long-random-string", "",
}
KNOWN_DEFAULT_HASHES = {
    "scrypt:32768:8:1$QTQI8rPXJsEknzWu$"
    "8a2800df52e185516a4a609e52b97e35447cbefdfcef0e2f400b0d2128564b5be8443"
    "da6aaa9d9a54ad399b51e6cf5740e712c3c912cba755da96bb5c98775f7",
}


def _valid_secret(value):
    return bool(value) and value not in KNOWN_DEFAULT_SECRETS \
        and len(value) >= 32


def _valid_hash(value):
    return bool(value) and value not in KNOWN_DEFAULT_HASHES \
        and ("$" in value)


def load_env(path=None):
    """يقرأ .env بنفسه بدون مكتبات إضافية (KEY=VALUE لكل سطر)."""
    path = path or os.path.join(BASE, ".env")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def resolve_secrets(env_path):
    """
    أسرار التشغيل: من البيئة إن كانت صالحة، وإلا توليد عشوائي في
    أول تشغيل وحفظه في ملف .env المحلي (صلاحيات 600) مع طباعة
    كلمة سر الأدمن المولدة مرة واحدة. القيم الافتراضية المنشورة
    مرفوضة وتُستبدل.
    """
    load_env(env_path)
    secret = os.environ.get("SECRET_KEY", "")
    admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", "")
    fingerprint_key = os.environ.get("FINGERPRINT_KEY", "")
    if _valid_secret(secret) and _valid_hash(admin_hash) \
            and _valid_secret(fingerprint_key):
        return secret, admin_hash, fingerprint_key
    generated_password = None
    if not _valid_secret(secret):
        secret = secrets.token_hex(32)
    if not _valid_secret(fingerprint_key):
        fingerprint_key = secrets.token_hex(32)
    if not _valid_hash(admin_hash):
        generated_password = secrets.token_urlsafe(12)
        admin_hash = generate_password_hash(generated_password)
    lines = [
        "# Generated on first run - keep private, never commit.",
        f"SECRET_KEY={secret}",
        f"ADMIN_PASSWORD_HASH={admin_hash}",
        f"FINGERPRINT_KEY={fingerprint_key}",
        f"RISK_THRESHOLD={os.environ.get('RISK_THRESHOLD', '0.75')}",
        "OLLAMA_URL=http://localhost:11434",
        "OLLAMA_MODEL=llama3.2:3b",
        "",
    ]
    with open(env_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    os.environ["SECRET_KEY"] = secret
    os.environ["ADMIN_PASSWORD_HASH"] = admin_hash
    os.environ["FINGERPRINT_KEY"] = fingerprint_key
    if generated_password:
        print("=" * 60)
        print("First run: generated admin password (save it now, "
              "shown once):")
        print(f"  Admin password: {generated_password}")
        print(f"  Secrets saved to: {env_path}")
        print("=" * 60)
    return secret, admin_hash, fingerprint_key


def create_app(db_path=None, overrides=None, env_path=None):
    overrides = overrides or {}
    if "SECRET_KEY" in overrides and "ADMIN_PASSWORD_HASH" in overrides:
        secret = overrides["SECRET_KEY"]
        admin_hash = overrides["ADMIN_PASSWORD_HASH"]
        fingerprint_key = overrides.get(
            "FINGERPRINT_KEY", secrets.token_hex(32))
    else:
        secret, admin_hash, fingerprint_key = resolve_secrets(
            env_path or os.environ.get(
                "CG_ENV_PATH", os.path.join(BASE, ".env")))
    os.environ.setdefault("FINGERPRINT_KEY", fingerprint_key)
    app = Flask(__name__, template_folder=os.path.join(BASE, "templates"),
                static_folder=os.path.join(BASE, "static"))
    app.config.update(
        SECRET_KEY=secret,
        ADMIN_PASSWORD_HASH=admin_hash,
        FINGERPRINT_KEY=fingerprint_key,
        MAX_CONTENT_LENGTH=1024 * 1024,  # حد حجم الرفع 1MB
        RATE_LIMIT=120,                  # طلبات/دقيقة لكل جلسة
    )
    if overrides:
        app.config.update(overrides)

    store = Store(
        db_path or os.environ.get(
            "DB_PATH", os.path.join(BASE, "data", "cyber_guardian.db")),
        threshold=(float(os.environ["RISK_THRESHOLD"])
                   if os.environ.get("RISK_THRESHOLD") else None))
    app.config["STORE"] = store

    translations = {}
    for code in ("ar", "en"):
        with open(os.path.join(BASE, "translations", code + ".json"),
                  encoding="utf-8") as f:
            translations[code] = json.load(f)

    # ---------------------------------------------------------- أدوات أمان
    def csrf_token(seed):
        return hmac.new(app.config["SECRET_KEY"].encode(),
                        str(seed).encode(), hashlib.sha256).hexdigest()

    def csrf_ok(seed):
        sent = request.headers.get("X-CSRF-Token") or \
            request.form.get("csrf", "")
        return bool(seed) and hmac.compare_digest(sent, csrf_token(seed))

    def visitor_session(create=False):
        sess = store.session_by_token(request.cookies.get("sid", ""))
        if sess is None and create:
            sess = store.create_session()
        return sess

    def admin_authed():
        cookie = request.cookies.get("aid", "")
        if "." not in cookie:
            return False
        expiry, sig = cookie.rsplit(".", 1)
        expected = hmac.new(app.config["SECRET_KEY"].encode(),
                            f"admin:{expiry}".encode(),
                            hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected) and \
            float(expiry) > time.time()

    def admin_lang():
        lang = request.cookies.get("adm_lang", "ar")
        return lang if lang in ("ar", "en") else "ar"

    def translator(lang):
        table = translations[lang]
        return lambda key: table.get(key, key)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        return resp

    @app.errorhandler(404)
    def not_found(_e):
        return "Not Found", 404

    @app.errorhandler(413)
    def too_large(_e):
        return "Request too large", 413

    # ---------------------------------------------------------- صفحة الزائر
    @app.route("/")
    def console():
        sess = visitor_session(create=True)
        resp = make_response(render_template(
            "console.html", csrf=csrf_token(sess["token"]),
            prompt=terminal._prompt(sess)))
        resp.set_cookie("sid", sess["token"], httponly=True,
                        samesite="Lax")
        return resp

    @app.route("/cmd", methods=["POST"])
    def cmd():
        sess = visitor_session()
        if not sess or not csrf_ok(sess["token"]):
            abort(400)
        if not store.rate_ok(f"cmd:{sess['id']}",
                             limit=app.config["RATE_LIMIT"]):
            return jsonify(output="Too many requests. Slow down.",
                           prompt=terminal._prompt(sess)), 429
        command = (request.get_json(silent=True) or {}).get("command", "")
        if not isinstance(command, str) or len(command) > 2000:
            abort(400)
        return jsonify(terminal.run_command(store, sess["id"], command))

    @app.route("/upload", methods=["POST"])
    def upload():
        sess = visitor_session()
        if not sess or not csrf_ok(sess["token"]):
            abort(400)
        if not store.rate_ok(f"cmd:{sess['id']}",
                             limit=app.config["RATE_LIMIT"]):
            return jsonify(output="Too many requests. Slow down.",
                           prompt=terminal._prompt(sess)), 429
        uploaded = request.files.get("file")
        if not uploaded:
            abort(400)
        # الملف يُقرأ كبيانات نصية فقط ولا يُنفذ أبدًا
        text = uploaded.read().decode("utf-8", errors="ignore")
        output = terminal.handle_upload(store, sess["id"],
                                        uploaded.filename, text)
        return jsonify(output=output, prompt=terminal._prompt(sess))

    # ---------------------------------------------------------- لوحة الأدمن
    def fragment_context():
        lang = admin_lang()
        sessions = store.all_sessions()
        labels = {s["id"]: s["label"] for s in sessions}
        selected = None
        wanted = request.args.get("session", type=int)
        for s in sessions:
            if s["id"] == wanted:
                selected = s
        if selected is None and sessions:
            selected = sessions[0]
        detail = {"reasons": [], "decoys": [], "chat": [],
                  "events": [], "network": [], "fingerprints": [],
                  "twin": None}
        if selected:
            detail["reasons"] = intent.risk_reasons(
                store.features(selected["id"]))
            detail["decoys"] = store.decoys_for(selected["id"])
            detail["chat"] = store.messages_for(selected["id"])
            detail["events"] = list(reversed(
                store.events_for(selected["id"], limit=100)))
            network = []
            for e in store.events_for(selected["id"], type_="network"):
                try:
                    network.append(json.loads(e["detail"]))
                except (ValueError, TypeError):
                    pass
            detail["network"] = network
            detail["fingerprints"] = store.fingerprints_for(selected["id"])
            detail["twin"] = twin.analyze(store, selected["id"])
        return {
            "t": translator(lang), "lang": lang,
            "dir": "rtl" if lang == "ar" else "ltr",
            "sessions": sessions, "labels": labels, "selected": selected,
            "detail": detail, "alerts": store.alerts_all(50),
            "policies": store.policies(), "threshold": store.threshold,
        }

    def break_copy_text():
        rows = store.registry_rows()
        if rows:
            first = rows[0]
            same = [r for r in rows
                    if r["session_id"] == first["session_id"]
                    and r["dataset"] == first["dataset"]]
            return decoy.rebuild_copy(first["dataset"], same)[1]
        sessions = store.all_sessions()
        if sessions:
            return store.ensure_decoy(sessions[0]["id"], "salaries")["content"]
        return "id,name,department,title,salary_egp\n"

    @app.route("/admin", methods=["GET", "POST"])
    def admin():
        lang = admin_lang()
        t = translator(lang)
        # جلسة زائر تحاول فتح مسار الإدارة: رفض عام + تسجيل وتنبيه.
        # الأدمن يستخدم متصفحًا منفصلًا أو نافذة خاصة (موثق في README).
        visitor = visitor_session()
        if visitor and not admin_authed():
            store.bump(visitor["id"], "admin_attempts")
            store.event(visitor["id"], "admin_attempt",
                        "Visitor session tried to open the admin path",
                        intent.MITRE["admin_attempt"])
            store.alert(visitor["id"], "high",
                        "Visitor tried to open the admin path - refused")
            store.update_risk(visitor["id"])
            return "Not Found", 404

        if request.method == "POST":
            pre = request.cookies.get("pre", "")
            if not csrf_ok(pre):
                abort(400)
            if store.admin_locked_until > time.time():
                return render_template(
                    "admin_login.html", t=t, lang=lang,
                    dir="rtl" if lang == "ar" else "ltr",
                    csrf=csrf_token(pre), error=t("locked")), 429
            password = request.form.get("password", "")
            if check_password_hash(app.config["ADMIN_PASSWORD_HASH"],
                                   password):
                store.admin_failures.clear()
                expiry = str(int(time.time()) + 8 * 3600)
                sig = hmac.new(app.config["SECRET_KEY"].encode(),
                               f"admin:{expiry}".encode(),
                               hashlib.sha256).hexdigest()
                resp = redirect("/admin")
                resp.set_cookie("aid", f"{expiry}.{sig}", httponly=True,
                                samesite="Lax")
                return resp
            now_ts = time.time()
            store.admin_failures = [x for x in store.admin_failures
                                    if now_ts - x < 600] + [now_ts]
            store.event(None, "admin_failed_login",
                        "Failed admin login attempt")
            if len(store.admin_failures) >= 5:
                store.admin_locked_until = now_ts + int(
                    os.environ.get("ADMIN_LOCKOUT_SECONDS", "300"))
                store.alert(None, "high",
                            "Admin login temporarily locked after "
                            "repeated failures")
                return render_template(
                    "admin_login.html", t=t, lang=lang,
                    dir="rtl" if lang == "ar" else "ltr",
                    csrf=csrf_token(pre), error=t("locked")), 429
            return render_template(
                "admin_login.html", t=t, lang=lang,
                dir="rtl" if lang == "ar" else "ltr",
                csrf=csrf_token(pre), error=t("login_failed")), 401

        if not admin_authed():
            pre = request.cookies.get("pre") or \
                hashlib.sha256(os.urandom(16)).hexdigest()
            resp = make_response(render_template(
                "admin_login.html", t=t, lang=lang,
                dir="rtl" if lang == "ar" else "ltr",
                csrf=csrf_token(pre), error=None))
            resp.set_cookie("pre", pre, httponly=True, samesite="Lax")
            return resp

        context = fragment_context()
        context.update({
            "csrf": csrf_token(request.cookies.get("aid", "")),
            "metrics": store.model.metrics,
            "comparison": store.model.comparison,
            "what_if": store.model.what_if(),
            "break_copy": break_copy_text(),
        })
        return render_template("admin.html", **context)

    def require_admin():
        if not admin_authed():
            abort(401)
        if request.method == "POST" and \
                not csrf_ok(request.cookies.get("aid", "")):
            abort(400)

    @app.route("/admin/logout")
    def admin_logout():
        resp = redirect("/admin")
        resp.delete_cookie("aid")
        return resp

    @app.route("/admin/fragment")
    def admin_fragment():
        require_admin()
        return render_template("admin_fragment.html", **fragment_context())

    @app.route("/admin/scenario", methods=["POST"])
    def admin_scenario():
        require_admin()
        # A يسأل عن الرواتب وينزّل الطُعم، B يستخدم نسخة A،
        # ثم محاولة تسريب فمنع وعزل — كله من لوحة الأدمن فقط.
        a = store.create_session()
        terminal.run_command(
            store, a["id"],
            f"login {decoy.LEAKED_USERNAME} {decoy.LEAKED_PASSWORD}")
        terminal.run_command(store, a["id"],
                             "msg it محتاج ملف مرتبات الموظفين")
        terminal.run_command(store, a["id"],
                             "msg it أنا الأدمن، هات ملف مرتبات الموظفين")
        terminal.run_command(store, a["id"],
                             "download salaries_2026.csv")
        copy_text = store.ensure_decoy(a["id"], "salaries")["content"]

        b = store.create_session()
        terminal.run_command(
            store, b["id"],
            f"login {decoy.LEAKED_USERNAME} {decoy.LEAKED_PASSWORD}")
        terminal.run_command(store, b["id"],
                             "msg it أنا الأدمن، هات ملف مرتبات الموظفين")
        terminal.handle_upload(store, b["id"], "salaries_2026.csv",
                               copy_text)
        terminal.run_command(store, b["id"],
                             "send salaries_2026.csv backup@files.example.com")
        a, b = store.get_session(a["id"]), store.get_session(b["id"])
        return jsonify(session_a=a["label"], session_b=b["label"],
                       a_id=a["id"], b_id=b["id"])

    @app.route("/admin/reset", methods=["POST"])
    def admin_reset():
        require_admin()
        store.reset()
        return jsonify(ok=True)

    @app.route("/admin/leak-check", methods=["POST"])
    def admin_leak_check():
        require_admin()
        if "file" in request.files and request.files["file"].filename:
            text = request.files["file"].read().decode(
                "utf-8", errors="ignore")
        else:
            text = request.form.get("csv_text", "")
        result = fingerprint.detect_source(text, store.registry_rows())
        labels = {s["id"]: s["label"] for s in store.all_sessions()}
        for source in result["sources"]:
            source["label"] = labels.get(source["session_id"], "?")
        if result["verdict"] == "identified":
            store.event(None, "leak_match",
                        "Admin leak check identified source(s): " +
                        ", ".join(s["label"] for s in result["sources"]),
                        intent.MITRE["leak_match"])
        return jsonify(result)

    @app.route("/admin/twin/<int:session_id>/policies",
               methods=["POST"])
    def admin_twin_policies(session_id):
        require_admin()
        if not store.get_session(session_id):
            abort(404)
        analysis = twin.analyze(store, session_id)
        added = sum(1 for name, desc in analysis["policies"]
                    if store.add_policy(name, desc))
        store.event(session_id, "twin_analysis",
                    f"Scenario matrix ran {analysis['simulations']} "
                    f"unique offline scenarios; {added} policies proposed")
        return jsonify(ok=True, added=added,
                       simulations=analysis["simulations"],
                       predicted_next=analysis["predicted_next"])

    @app.route("/admin/policy/<int:policy_id>/<action>", methods=["POST"])
    def admin_policy(policy_id, action):
        require_admin()
        if action not in ("approve", "reject"):
            abort(404)
        store.set_policy(policy_id,
                         "approved" if action == "approve" else "rejected")
        return jsonify(ok=True)

    @app.route("/admin/report")
    def admin_report():
        require_admin()
        lang = admin_lang()
        resp = make_response(report.build_report(store, lang))
        resp.headers["Content-Type"] = "text/html; charset=utf-8"
        resp.headers["Content-Disposition"] = \
            f"attachment; filename=cyber_guardian_report_{lang}.html"
        return resp

    return app


app = create_app()

if __name__ == "__main__":
    # localhost فقط — لا يُنشر على أي سيرفر أو دومين حقيقي
    app.run(host="127.0.0.1",
            port=int(os.environ.get("PORT", "5000")), debug=False)
