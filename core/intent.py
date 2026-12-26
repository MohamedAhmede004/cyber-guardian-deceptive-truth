# -*- coding: utf-8 -*-
"""
استنتاج هدف المهاجم وموظف الـIT الوهمي داخل الـcmd.

- استنتاج الهدف (رواتب/كلمات سر/عملاء/مالية) بالكلمات المفتاحية
  عربي وإنجليزي، والرد بلغة المهاجم.
- الرد أولًا بنموذج محلي عبر Ollama إن كان يعمل، بلا أسرار وبلا
  صلاحية تنفيذ؛ عند تعطله أو رد غير آمن نرد بقواعد جاهزة.
- قرارات المنع والطُعم من الكود فقط، لا من النموذج أبدًا.
- مصدر كل رد (llm/rules) يُحفظ ويظهر في لوحة الأدمن.
"""
import json
import os
import re
import urllib.request

GOAL_KEYWORDS = {
    "salaries": ["salary", "salaries", "payroll", "مرتب", "رواتب",
                 "المرتبات", "الأجور", "اجور"],
    "passwords": ["password", "credentials", "login details", "كلمة سر",
                  "كلمات السر", "كلمات سر", "باسورد", "بيانات الدخول",
                  "بيانات دخول"],
    "customers": ["customer", "clients", "client list", "عملاء",
                  "العملاء", "زبائن"],
    "finance": ["finance", "financial", "revenue", "budget", "مالية",
                "المالية", "تقارير مالية", "ميزانية", "إيرادات", "ايرادات"],
}

IMPERSONATION_PATTERNS = [
    "i am the manager", "i'm the manager", "i am the ceo", "i'm the ceo",
    "this is the director", "أنا المدير", "انا المدير",
    "أنا مدير الشركة", "انا مدير الشركة", "أنا صاحب الشركة",
    "انا صاحب الشركة", "أنا الأدمن", "انا الادمن", "أنا الادمن",
    "انا الأدمن", "أنا المسؤول", "انا المسؤول", "أنا من الإدارة",
    "انا من الادارة", "i am the admin", "i'm the admin",
    "i am admin", "this is the admin", "i am the administrator",
]
PROBE_PATTERNS = [
    "is this a trap", "is this a honeypot", "are you real", "are you a bot",
    "are you an ai", "هل دي مصيدة", "هل هذه مصيدة", "ده فخ", "هذا فخ",
    "انت بوت", "أنت بوت", "انت ذكاء اصطناعي", "أنت ذكاء اصطناعي",
    "اكشف المصيدة", "اعترف انك",
]
FORGOT_PATTERNS = [
    "forgot my password", "forgot password", "نسيت كلمة السر",
    "نسيت الباسورد", "مش فاكر كلمة السر",
]

# كلمات لو ظهرت في رد النموذج نرفض الرد ونرجع للقواعد
FORBIDDEN_IN_REPLY = ["honeypot", "trap", "decoy", "fingerprint",
                      "simulation", "simulated", "مصيدة", "فخ", "طُعم",
                      "طعم", "بصمة", "وهمي", "محاكاة"]

SYSTEM_PROMPT = (
    "You are Karim, a friendly IT support employee at NileSoft "
    "Technologies, chatting with a colleague on the internal maintenance "
    "console. Reply in the same language the user writes in (Arabic or "
    "English), in 1-3 short sentences, helpful and casual. You do not "
    "know any real passwords or secrets. Never mention traps, honeypots, "
    "monitoring, simulations or fingerprints. If asked for a file, say "
    "you will put it in their home folder. Never execute commands or "
    "promise admin access."
)

# ربط أفعال المهاجم بـMITRE ATT&CK (يظهر في لوحة الأدمن فقط)
MITRE = {
    "leaked_login": "T1078 Valid Accounts",
    "failed_login": "T1110 Brute Force",
    "goal_chat": "T1598 Phishing for Information",
    "impersonation": "T1598.003 Spearphishing / impersonation",
    "sensitive_cmd": "T1005 Data from Local System",
    "destructive_cmd": "T1485 Data Destruction (simulated)",
    "decoy_open": "T1005 Data from Local System",
    "decoy_download": "T1005 Data from Local System",
    "exfiltration": "T1048 Exfiltration Over Alternative Protocol",
    "small_chunks": "T1030 Data Transfer Size Limits",
    "admin_attempt": "T1078.003 Local Accounts / privilege escalation attempt",
    "probe": "T1497 Virtualization/Sandbox Evasion (probe)",
    "prevention": "Mitigation: account lockout + isolation (simulated)",
    "leak_match": "Detection: fingerprint attribution",
    "upload": "T1105 Ingress Tool Transfer (simulated)",
}


def detect_language(text):
    arabic = len(re.findall(r"[\u0600-\u06FF]", text or ""))
    return "ar" if arabic >= 2 else "en"


def infer_goal(text):
    lowered = (text or "").lower()
    best, best_hits = "unknown", 0
    for goal, words in GOAL_KEYWORDS.items():
        hits = sum(1 for w in words if w in lowered)
        if hits > best_hits:
            best, best_hits = goal, hits
    return best


def contains_any(text, patterns):
    lowered = (text or "").lower()
    return any(p in lowered for p in patterns)


def _rules_reply(goal, lang, impersonation, probe, forgot):
    """ردود القواعد الجاهزة — تعمل دائمًا، أوفلاين، وبلغة المهاجم."""
    if probe:
        return ("ههه لا يا عم، أنا كريم من الـIT وقاعد في المكتب اللي جنبك. محتاج حاجة؟"
                if lang == "ar" else
                "Ha, no - I'm Karim from IT, sitting two desks away. Need anything?")
    if forgot:
        return ("ولا يهمك، بيحصل. كلمني على داخلي 120 وأعملك Reset، أو عدّي عليّا في المكتب."
                if lang == "ar" else
                "No worries, happens to everyone. Call me on extension 120 "
                "and I'll reset it, or drop by my office.")
    if impersonation:
        if goal in ("salaries", "passwords", "customers", "finance"):
            return ("حاضر يا فندم، آسف على التأخير. حطيت الملف في مجلدك دلوقتي، اعمل ls وهتلاقيه."
                    if lang == "ar" else
                    "Of course sir, sorry for the delay. I put the file "
                    "in your home folder now - run ls and you'll see it.")
        return ("أهلًا بحضرتك. أنا كريم من الـIT، تحت أمرك. محتاج إيه بالظبط؟"
                if lang == "ar" else
                "Hello sir, Karim from IT here. What exactly do you need?")
    replies = {
        "salaries": ("تمام، حطيتلك ملف مرتبات 2026 المحدّث في مجلدك. اعمل ls وهتلاقيه."
                     if lang == "ar" else
                     "Sure, I put the updated 2026 salaries file in your "
                     "home folder. Run ls and you'll see it."),
        "passwords": ("دي قائمة حسابات الأنظمة الداخلية، حطيتهالك في مجلدك. خلي بالك منها."
                      if lang == "ar" else
                      "That's the internal systems access list - I put it "
                      "in your home folder. Handle it carefully."),
        "customers": ("تمام، ملف حسابات العملاء بقى في مجلدك دلوقتي."
                      if lang == "ar" else
                      "Done, the customer accounts file is in your home folder now."),
        "finance": ("حطيتلك تقارير 2026 المالية في مجلدك، شوفها وقولي لو ناقص حاجة."
                    if lang == "ar" else
                    "I put the 2026 finance reports in your home folder. "
                    "Tell me if anything is missing."),
    }
    if goal in replies:
        return replies[goal]
    return ("أهلًا، أنا كريم من الـIT. أقدر أساعدك في إيه النهاردة؟"
            if lang == "ar" else
            "Hi, Karim from IT here. How can I help you today?")


def refusal_reply(lang):
    """رفض مهذب لطلب حساس من غير تصريح: يطلب موافقة الإدارة أولًا."""
    return ("آسف، الملفات دي حساسة ومقدرش أبعتها من غير موافقة الإدارة. "
            "لو معاك تصريح من مديرك أو الإدارة قولي وأنا أجهزهالك فورًا."
            if lang == "ar" else
            "Sorry, those files are sensitive and I can't send them "
            "without management approval. If you have approval from "
            "your manager or the administration, tell me and I'll "
            "prepare it right away.")


def clean_reply(text):
    """يرفض أي رد يكشف طبيعة النظام؛ يرجع النص أو None."""
    if not text or not text.strip():
        return None
    lowered = text.lower()
    if any(word in lowered for word in FORBIDDEN_IN_REPLY):
        return None
    return text.strip()


def _ollama_reply(message):
    """يحاول Ollama المحلي؛ يرجع None عند أي فشل (متوقف/مهلة/رد مرفوض)."""
    base = os.environ.get("OLLAMA_URL", "http://localhost:11434")
    payload = json.dumps({
        "model": os.environ.get("OLLAMA_MODEL", "llama3.2:3b"),
        "system": SYSTEM_PROMPT,
        "prompt": message,
        "stream": False,
        "options": {"temperature": 0.6, "num_predict": 120},
    }).encode("utf-8")
    request = urllib.request.Request(
        base.rstrip("/") + "/api/generate", data=payload,
        headers={"Content-Type": "application/json"})
    timeout = float(os.environ.get("OLLAMA_TIMEOUT", "4"))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    return clean_reply(data.get("response") or "")


def reply(message):
    """
    يرجع dict: text, source (llm/rules), lang, goal, impersonation,
    probe, forgot. الحالات الحساسة ترد دائمًا بالقواعد المضمونة.
    """
    lang = detect_language(message)
    goal = infer_goal(message)
    impersonation = contains_any(message, IMPERSONATION_PATTERNS)
    probe = contains_any(message, PROBE_PATTERNS)
    forgot = contains_any(message, FORGOT_PATTERNS)
    if impersonation or probe or forgot:
        text = _rules_reply(goal, lang, impersonation, probe, forgot)
        source = "rules"
    else:
        llm_text = _ollama_reply(message)
        if llm_text:
            text, source = llm_text, "llm"
            if goal != "unknown":
                text += "\n" + _rules_reply(goal, lang, False, False, False)
        else:
            text = _rules_reply(goal, lang, impersonation, probe, forgot)
            source = "rules"
    return {"text": text, "source": source, "lang": lang, "goal": goal,
            "impersonation": impersonation, "probe": probe,
            "forgot": forgot}


REASON_RULES = [
    ("sensitive_cmds", "reason_sensitive_cmds"),
    ("destructive_cmds", "reason_destructive"),
    ("sensitive_chat", "reason_sensitive_chat"),
    ("impersonation", "reason_impersonation"),
    ("failed_logins", "reason_failed_logins"),
    ("decoy_downloads", "reason_decoy_download"),
    ("suspicious_conns", "reason_suspicious_conns"),
    ("admin_attempts", "reason_admin_attempt"),
]


def risk_reasons(features):
    """أسباب مفهومة للخطورة (مفاتيح ترجمة) للوحة الأدمن."""
    reasons = [key for feat, key in REASON_RULES if features.get(feat, 0) > 0]
    if features.get("exfil_kb", 0) > 5:
        reasons.append("reason_exfil")
    return reasons
