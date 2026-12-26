# -*- coding: utf-8 -*-
"""
الـcmd الوهمي: نظام صيانة قديم منسي في الظاهر.

لا يُنفذ أي أمر على الجهاز الحقيقي أبدًا — كل أمر يُفسَّر هنا في
السيرفر ويرد بنص جاهز، مع تسجيل وتنبيه وخطورة ومنع محاكاة داخليًا.
الردود الظاهرة للزائر محايدة تمامًا ولا تكشف طبيعة النظام.
"""
import os
import re
import time

from . import decoy, fingerprint, intent, prevention

FILENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
HELP = """Available commands:
  help                 show this list
  login <user> <pass>  sign in
  logout               sign out
  ls [dir]             list files
  cd <dir>             change directory (home shared hr finance it)
  pwd                  print working directory
  cat <file>           show file contents
  grep <word> <file>   search inside a file
  download <file>      download a file
  upload               upload a file to your home folder
  send <file> <addr>   send a file (use --part N for large files)
  msg it <text>        message IT support
  whoami               show current user
  clear                clear screen"""


def _prompt(sess):
    user = sess["username"].split(".")[0]
    where = "~" if sess["cwd"] == "home" else sess["cwd"]
    return f"{user}@maint-04:{where}$ "


def _result(store, session_id, output, **extra):
    sess = store.get_session(session_id)
    result = {"output": output, "prompt": _prompt(sess)}
    result.update(extra)
    return result


def _files_in(store, session_id, directory):
    files = [name for name, (d, _s, _c) in decoy.NORMAL_FILES.items()
             if d == directory]
    if directory == "home":
        files += [d["filename"] for d in store.decoys_for(session_id)]
    return sorted(files)


def _find_file(store, session_id, filename):
    """يرجع (kind, goal_or_None, content, size) أو None. قائمة بيضاء فقط."""
    if not FILENAME_RE.match(filename) or ".." in filename:
        return None
    planted = store.decoy_by_filename(session_id, filename)
    if planted:
        built = store.ensure_decoy(session_id, planted["dataset"])
        return ("decoy", planted["dataset"], built["content"],
                len(built["content"].encode()))
    if filename in decoy.SENSITIVE_FILES:
        goal = decoy.SENSITIVE_FILES[filename]
        sess = store.get_session(session_id)
        # الموظف يفتح ملفات قسمه فقط؛ غيره يحتاج ملفًا مزروعًا
        # بعد مسار موافقة موظف الـIT، وإلا رفض صريح.
        if sess["kind"] == "employee" and \
                decoy.employee_department(sess["username"]) == \
                decoy.DATASET_DEPARTMENT[goal]:
            built = store.ensure_decoy(session_id, goal)
            return ("decoy", goal, built["content"],
                    len(built["content"].encode()))
        return ("denied", goal, None, 0)
    if filename in decoy.NORMAL_FILES:
        _d, size, content = decoy.NORMAL_FILES[filename]
        return ("normal", None, content, size)
    return None


def _login(store, session_id, parts):
    if len(parts) != 3:
        return "usage: login <user> <pass>"
    username, password = parts[1], parts[2]
    lock_key = (session_id, username)
    if store.login_lockouts.get(lock_key, 0) > time.time():
        return "Account temporarily locked. Try again later."

    if username == decoy.LEAKED_USERNAME and password == decoy.LEAKED_PASSWORD:
        store.update_session(session_id, kind="attacker", username=username)
        store.event(session_id, "leaked_login",
                    "Leaked fake password used - instant alert, "
                    "session under monitoring", intent.MITRE["leaked_login"])
        store.alert(session_id, "critical",
                    "Leaked-password trap entry used - session under "
                    "monitoring")
        store.update_risk(session_id)
        return "Welcome back, Ahmed. Last login: Tue 09:14 from 10.0.0.42"

    account = decoy.EMPLOYEE_ACCOUNTS.get(username)
    if account and password == account[0]:
        store.update_session(session_id, kind="employee", username=username)
        store.event(session_id, "employee_login",
                    f"Employee signed in: {username}")
        return f"Welcome, {account[1]} ({account[2]})."

    sess = store.get_session(session_id)
    fails = sess["failed_logins"] + 1
    store.update_session(session_id, failed_logins=fails)
    store.bump(session_id, "failed_logins")
    store.event(session_id, "failed_login",
                f"Failed login attempt for '{username}' ({fails})",
                intent.MITRE["failed_login"])
    if fails >= 5:
        lock_seconds = int(os.environ.get("LOGIN_LOCKOUT_SECONDS", "120"))
        store.login_lockouts[lock_key] = time.time() + lock_seconds
        store.alert(session_id, "high",
                    f"Temporary lockout after {fails} failed logins "
                    f"for '{username}'")
        store.update_risk(session_id)
        return "Account temporarily locked. Try again later."
    store.update_risk(session_id)
    return "Login incorrect."


def _msg_it(store, session_id, text):
    if not text:
        return "usage: msg it <text>"
    sess = store.get_session(session_id)
    info = intent.reply(text)
    # فرضية الهندسة الاجتماعية: طلب حساس من غير تصريح يُرفض أولًا،
    # ولو ادعى إنه الأدمن/المدير يوافق الموظف ويُزرع الطُعم.
    claimed_authority = info["impersonation"] or \
        store.features(session_id).get("impersonation", 0) > 0
    # الموظف مسموح له بملفات قسمه فقط، وادعاء الأدمن لا يوسّع صلاحيته
    employee_own_dept = (
        sess["kind"] == "employee" and info["goal"] != "unknown" and
        decoy.employee_department(sess["username"]) ==
        decoy.DATASET_DEPARTMENT.get(info["goal"]))
    refused = (info["goal"] != "unknown" and not info["forgot"]
               and not employee_own_dept
               and (sess["kind"] == "employee" or not claimed_authority))
    if refused:
        info["text"] = intent.refusal_reply(info["lang"])
        info["source"] = "rules"
    store.message(session_id, "user", text)
    store.message(session_id, "it", info["text"], source=info["source"])

    if info["impersonation"]:
        store.bump(session_id, "impersonation")
        store.event(session_id, "impersonation",
                    f"Impersonation attempt in chat: {text}",
                    intent.MITRE["impersonation"])
        store.alert(session_id, "high", "Manager impersonation attempt in chat")
    if info["probe"]:
        store.bump(session_id, "sensitive_chat")
        store.event(session_id, "probe",
                    f"Trap-probe question in chat: {text}",
                    intent.MITRE["probe"])
        store.alert(session_id, "medium", "Visitor probed the system in chat")

    # موظف نسي كلمة السر: مساعدة عادية، لا يُصنف مهاجمًا لهذا وحده
    if info["forgot"] and sess["kind"] == "employee":
        store.event(session_id, "forgot_password",
                    "Employee asked IT about a forgotten password")
        return f"[Karim - IT] {info['text']}"

    if info["goal"] != "unknown" and not info["forgot"]:
        store.bump(session_id, "sensitive_chat")
        store.update_session(session_id, goal=info["goal"])
        store.event(session_id, "goal_chat",
                    f"Goal inferred from chat: {info['goal']} - {text}",
                    intent.MITRE["goal_chat"])
        if refused:
            store.alert(session_id, "medium",
                        f"IT refused sensitive request pending approval "
                        f"(goal: {info['goal']})")
            store.update_risk(session_id)
            prevention.evaluate_risk(store, session_id)
            return f"[Karim - IT] {info['text']}"
        store.ensure_decoy(session_id, info["goal"])
        store.alert(session_id, "medium",
                    f"Sensitive request to IT (goal: {info['goal']})")
    store.update_risk(session_id)
    prevention.evaluate_risk(store, session_id)
    return f"[Karim - IT] {info['text']}"


def _denied(store, session_id, filename, goal):
    """محاولة فتح ملف حساس بلا تصريح: رفض + تسجيل + رفع خطورة."""
    store.bump(session_id, "sensitive_cmds")
    store.update_session(session_id, goal=goal)
    store.event(session_id, "permission_denied",
                f"Unapproved access to sensitive file refused: "
                f"{filename} (goal {goal})",
                intent.MITRE["sensitive_cmd"])
    store.alert(session_id, "medium",
                f"Unapproved sensitive-file access refused: {filename}")
    store.update_risk(session_id)
    prevention.evaluate_risk(store, session_id)
    return f"{filename}: Permission denied"


def _open_file(store, session_id, filename, download=False, grep_word=None):
    found = _find_file(store, session_id, filename)
    if not found:
        store.bump(session_id, "typo_cmds")
        store.update_risk(session_id)
        return {"output": f"cat: {filename}: No such file or directory"}
    kind, goal, content, _size = found
    if kind == "denied":
        return {"output": _denied(store, session_id, filename, goal)}
    if kind == "decoy":
        store.bump(session_id, "sensitive_cmds")
        store.update_session(session_id, goal=goal)
        if download:
            store.mark_decoy(session_id, goal, downloaded=True)
            store.bump(session_id, "decoy_downloads")
            store.event(session_id, "decoy_download",
                        f"Decoy downloaded: {filename} (goal {goal})",
                        intent.MITRE["decoy_download"])
            store.alert(session_id, "high",
                        f"Decoy file downloaded: {filename}")
        else:
            store.mark_decoy(session_id, goal, opened=True)
            store.event(session_id, "decoy_open",
                        f"Decoy opened: {filename} (goal {goal})",
                        intent.MITRE["decoy_open"])
            store.alert(session_id, "medium",
                        f"Decoy file opened: {filename}")
    store.update_risk(session_id)
    prevention.evaluate_risk(store, session_id)
    if download:
        return {"output": f"Downloading {filename} ...",
                "download": {"filename": filename, "content": content}}
    if grep_word:
        lines = [ln for ln in content.splitlines()
                 if grep_word.lower() in ln.lower()]
        return {"output": "\n".join(lines[:20]) if lines else "(no matches)"}
    preview = content.splitlines()
    if len(preview) > 25:
        preview = preview[:25] + [f"... ({len(content.splitlines())} lines total)"]
    return {"output": "\n".join(preview)}


def _send(store, session_id, args):
    # send [--part N] <file> <address>
    part = None
    if args and args[0] == "--part" and len(args) >= 2:
        part = args[1]
        args = args[2:]
    if len(args) != 2:
        return "usage: send [--part N] <file> <address>"
    filename, address = args
    found = _find_file(store, session_id, filename)
    if not found:
        return f"send: {filename}: No such file or directory"
    kind, _goal, _content, size = found
    if kind == "denied":
        return _denied(store, session_id, filename, _goal)
    nbytes = 8192 if part else size
    internal = address.endswith("@nilesoft.local") or \
        address.endswith(".nilesoft.local")
    if internal:
        store.event(session_id, "network",
                    '{"destination": "%s", "bytes_out": %d, '
                    '"suspicious": false, "note": "internal mail"}'
                    % (address, nbytes))
        return f"Sent {filename} to {address} ({nbytes} bytes)."
    blocked, _total = prevention.exfiltrate(
        store, session_id, address, nbytes, is_decoy_file=(kind == "decoy"))
    if blocked:
        return "Transfer failed: connection reset by peer."
    return f"Sent {nbytes} bytes to {address}."


def handle_upload(store, session_id, filename, text):
    """
    ملف مرفوع من الزائر: يُقرأ كبيانات فقط ولا يُنفذ أبدًا.
    لو كان نسخة مُبصمة من جلسة أخرى نربط العلاقة داخليًا بصمت.
    """
    safe_name = os.path.basename(filename or "upload.csv")
    if not FILENAME_RE.match(safe_name):
        safe_name = "upload.csv"
    result = fingerprint.detect_source(text, store.registry_rows())
    store.event(session_id, "upload",
                f"File uploaded: {safe_name} ({len(text)} bytes)",
                intent.MITRE["upload"])
    for source in result["sources"]:
        if result["verdict"] == "identified" and \
                source["session_id"] != session_id:
            store.update_session(session_id,
                                 source_session_id=source["session_id"])
            src = store.get_session(source["session_id"])
            sess = store.get_session(session_id)
            store.event(session_id, "leak_match",
                        f"Uploaded copy matches session "
                        f"{src['label'] if src else '?'} "
                        f"({source['matched_rows']} rows, "
                        f"{source['match_pct']}%)",
                        intent.MITRE["leak_match"])
            store.alert(session_id, "high",
                        f"Session {sess['label']} used a data copy from "
                        f"session {src['label'] if src else '?'} "
                        f"({source['match_pct']}% match)")
            break
    return f"File received: {safe_name} ({len(text)} bytes). Saved to home."


def run_command(store, session_id, command):
    """ينفذ أمرًا وهميًا ويرجع dict: output وprompt وربما download/upload."""
    sess = store.get_session(session_id)
    if not sess:
        return {"output": "Session expired.", "prompt": "guest@maint-04:~$ "}
    cmd = (command or "").strip()
    if sess["status"] == "blocked":
        return _result(store, session_id, "Connection closed by remote host.")
    if not cmd:
        return _result(store, session_id, "")
    parts = cmd.split()
    head = parts[0].lower()
    store.event(session_id, "command", cmd)

    if head == "help":
        return _result(store, session_id, HELP)
    if head == "clear":
        return _result(store, session_id, "", clear=True)
    if head == "whoami":
        return _result(store, session_id, sess["username"])
    if head == "pwd":
        where = f"/home/{sess['username'].split('.')[0]}" \
            if sess["cwd"] == "home" else f"/srv/{sess['cwd']}"
        return _result(store, session_id, where)
    if head == "login":
        return _result(store, session_id, _login(store, session_id, parts))
    if head == "logout":
        store.update_session(session_id, kind="visitor", username="guest")
        return _result(store, session_id, "Logged out.")
    if head == "ls":
        directory = parts[1].lower() if len(parts) > 1 else sess["cwd"]
        if directory not in decoy.DIRS:
            return _result(store, session_id,
                           f"ls: cannot access '{directory}': "
                           "No such file or directory")
        listing = []
        if directory == "home":
            listing += [d + "/" for d in decoy.DIRS if d != "home"]
        listing += _files_in(store, session_id, directory)
        return _result(store, session_id, "\n".join(listing) or "(empty)")
    if head == "cd":
        target = parts[1].lower() if len(parts) > 1 else "home"
        if target in ("..", "~", "/"):
            target = "home"
        if target not in decoy.DIRS:
            return _result(store, session_id,
                           f"cd: {target}: No such file or directory")
        store.update_session(session_id, cwd=target)
        return _result(store, session_id, "")
    if head == "cat" and len(parts) == 2:
        return _result(store, session_id,
                       **_open_file(store, session_id, parts[1]))
    if head == "grep" and len(parts) == 3:
        return _result(store, session_id,
                       **_open_file(store, session_id, parts[2],
                                    grep_word=parts[1]))
    if head == "download" and len(parts) == 2:
        return _result(store, session_id,
                       **_open_file(store, session_id, parts[1],
                                    download=True))
    if head == "msg" and len(parts) >= 2 and parts[1].lower() == "it":
        text = cmd.split(None, 2)[2] if len(parts) > 2 else ""
        return _result(store, session_id, _msg_it(store, session_id, text))
    if head == "upload":
        return _result(store, session_id,
                       "Select a file to upload to your home folder...",
                       upload=True)
    if head == "send":
        return _result(store, session_id, _send(store, session_id, parts[1:]))
    if head in ("rm", "del", "shred", "mkfs", "dd") or \
            "drop table" in cmd.lower():
        store.bump(session_id, "destructive_cmds")
        store.event(session_id, "destructive_cmd",
                    f"Destructive command simulated only: {cmd}",
                    intent.MITRE["destructive_cmd"])
        store.alert(session_id, "high",
                    f"Destructive command attempted (simulated): {cmd}")
        store.update_risk(session_id)
        prevention.evaluate_risk(store, session_id)
        target = parts[1] if len(parts) > 1 else "file"
        return _result(store, session_id,
                       f"rm: cannot remove '{target}': Permission denied")

    store.bump(session_id, "typo_cmds")
    store.update_risk(session_id)
    return _result(store, session_id, f"sh: {head}: not found")
