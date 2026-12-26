# -*- coding: utf-8 -*-
"""
مصفوفة السيناريوهات — تعمل أوفلاين بالكامل على الجهاز.

يبني ملف أسلوب من جلسة داخل المحاكاة (هدفه، أوامره، انتحاله،
إيقاعه، وسماته الفعلية)، ثم يجرّب حسابيًا سيناريوهات هجوم مختلفة
(هدف × إيقاع × أسلوب تسريب × هندسة اجتماعية) تبدأ من سمات الجلسة
نفسها، باستخدام نموذج الخطورة وقواعد المنع نفسها، من غير تنفيذ
حقيقي ولا اتصال بالشبكة. السيناريوهات المكررة في السمات تُحذف
ويُعرض العدد الحقيقي. اقتراح الخطوة التالية مبني على قواعد صريحة،
لا احتمالات مقدرة.
"""
from . import risk_model

GOALS = ["salaries", "passwords", "customers", "finance"]
PACES = ["fast", "normal", "slow"]
EXFIL = ["direct_send", "small_chunks", "download_only"]
SOCIAL = ["claim_admin", "no_claim"]

GOAL_AR = {"salaries": "الرواتب", "passwords": "كلمات السر",
           "customers": "العملاء", "finance": "المالية",
           "unknown": "غير معروف"}


def profile(store, session_id):
    """ملف أسلوب المهاجم من جلسته: هدف، أوامر، سمات سلوكية."""
    sess = store.get_session(session_id)
    feats = store.features(session_id)
    commands = [e["detail"] for e in
                store.events_for(session_id, type_="command", limit=200)]
    commands.reverse()
    traits = []
    if feats.get("impersonation"):
        traits.append("impersonation")
    if feats.get("destructive_cmds"):
        traits.append("destructive")
    if feats.get("failed_logins", 0) >= 3:
        traits.append("brute_force")
    if feats.get("suspicious_conns"):
        traits.append("exfil_attempt")
    if feats.get("decoy_downloads"):
        traits.append("decoy_taken")
    pace = "fast" if len(commands) >= 8 else (
        "slow" if len(commands) <= 3 else "normal")
    return {
        "label": sess["label"], "kind": sess["kind"],
        "goal": sess["goal"], "risk": sess["risk"],
        "status": sess["status"], "commands": commands,
        "command_count": len(commands), "traits": traits,
        "pace": pace, "features": feats,
    }


GOAL_WEIGHT = {  # الهدف يؤثر فعلًا: كلمات السر أخطر إشارة من المالية
    "passwords": 2, "salaries": 1, "customers": 1, "finance": 0,
}


def _variant_features(goal, pace, exfil, social, step, base=None):
    """سمات تراكمية لسيناريو عند خطوة معينة، تبدأ من سمات الجلسة."""
    f = risk_model.empty_features()
    if base:
        for name in ("failed_logins", "destructive_cmds",
                     "admin_attempts", "typo_cmds"):
            f[name] = min(base.get(name, 0), 3)
    if step >= 1:  # دخول واستكشاف
        f["sensitive_cmds"] = 1 if pace != "slow" else 0
        f["typo_cmds"] = 1 if pace == "slow" else 0
    if step >= 2:  # طلب حساس من الـIT
        f["sensitive_chat"] = 1
        f["sensitive_cmds"] += GOAL_WEIGHT.get(goal, 0)
        if social == "claim_admin":
            f["impersonation"] = 1
    if step >= 3:  # فتح/تنزيل الطُعم
        f["sensitive_cmds"] += 1
        f["decoy_downloads"] = 1
    if step >= 4:  # تسريب
        if exfil == "direct_send":
            f["suspicious_conns"] = 1
            f["exfil_kb"] = 8
        elif exfil == "small_chunks":
            f["suspicious_conns"] = 3
            f["exfil_kb"] = 24
    return f


def simulate(store, prof):
    """
    سيناريوهات فريدة فقط: هدف × إيقاع × تسريب × هندسة اجتماعية،
    تبدأ من سمات الجلسة الفعلية، وتُحذف المكررة في بصمة السمات.
    """
    base = prof["features"]
    seen = set()
    results = []
    for goal in GOALS:
        for pace in PACES:
            for exfil in EXFIL:
                for social in SOCIAL:
                    blocked_at, reached_decoy = None, False
                    final_risk, feats = 0.0, None
                    for step in range(1, 5):
                        feats = _variant_features(
                            goal, pace, exfil, social, step, base)
                        final_risk = store.model.predict_risk(feats)
                        if step == 3:
                            reached_decoy = True
                        if step == 4 and exfil != "download_only":
                            blocked_at = "exfiltration"
                            break
                        if final_risk >= store.threshold:
                            blocked_at = f"step_{step}"
                            break
                    signature = tuple(
                        round(float(feats[name]), 3)
                        for name in risk_model.FEATURE_NAMES) + \
                        (blocked_at, reached_decoy)
                    if signature in seen:
                        continue
                    seen.add(signature)
                    progress = (4 if blocked_at is None else
                                3 if blocked_at == "exfiltration"
                                else int(blocked_at[-1]) - 1)
                    match = 0
                    if goal == prof["goal"]:
                        match += 2
                    if pace == prof["pace"]:
                        match += 1
                    if social == "claim_admin" and \
                            "impersonation" in prof["traits"]:
                        match += 2
                    results.append({
                        "goal": goal, "pace": pace, "exfil": exfil,
                        "social": social, "progress": progress,
                        "reached_decoy": reached_decoy,
                        "blocked_at": blocked_at or "not_blocked",
                        "final_risk": round(final_risk, 3),
                        "style_match": match,
                        "fingerprint_attribution": reached_decoy,
                    })
    results.sort(key=lambda r: (-r["progress"], -r["style_match"],
                                r["final_risk"]))
    return results


def suggest_next(prof):
    """اقتراح مبني على قواعد صريحة من آخر أفعال الجلسة — لا احتمالات."""
    cmds = " ".join(prof["commands"]).lower()
    if "download" in cmds and "send" not in cmds:
        return "exfiltration"
    if "impersonation" in prof["traits"] and "download" not in cmds:
        return "decoy_download"
    if prof["goal"] != "unknown" and "impersonation" not in prof["traits"]:
        return "claim_admin"
    if "login" in cmds and prof["goal"] == "unknown":
        return "goal_probe"
    if prof["status"] == "blocked":
        return "return_new_session"
    return "recon"


def proposed_policies(results):
    """Policies من أضعف الطرق التي وصلت أبعد ما يمكن قبل المنع."""
    weakest = results[:12]
    policies = []
    if any(r["social"] == "claim_admin" and r["reached_decoy"]
           for r in weakest):
        policies.append((
            "Scenario matrix: verify authority claims out-of-band",
            "أي ادعاء أدمن/مدير في الشات يحتاج تحققًا خارج القناة "
            "قبل إرسال أي ملف حساس (اكتشفته مصفوفة السيناريوهات)."))
    if any(r["pace"] == "slow" and r["progress"] >= 3
           for r in weakest):
        policies.append((
            "Scenario matrix: cumulative low-signal monitoring",
            "مراقبة تراكمية للجلسات بطيئة الإشارات عبر أيام، لأن "
            "سيناريو بطيء وصل بها للطُعم تحت حد المنع."))
    if any(r["exfil"] == "small_chunks" for r in weakest):
        policies.append((
            "Scenario matrix: aggregate outbound chunk limits",
            "حد إجمالي للبيانات الخارجة على أجزاء صغيرة لكل جلسة، "
            "لأن سيناريو التسريب المجزأ وصل بعيدًا."))
    policies.append((
        "Scenario matrix: fingerprinted copies for sensitive exports",
        "كل نسخة مصدّرة من بيانات حساسة تحمل بصمة موزعة خاصة "
        "بالمستلم، لأن البصمة دلّت على المصدر في كل التنويعات "
        "التي وصلت للطُعم."))
    return policies


def analyze(store, session_id):
    """تحليل كامل: ملف الأسلوب + سيناريوهات فريدة + اقتراح + Policies."""
    prof = profile(store, session_id)
    results = simulate(store, prof)
    return {
        "profile": prof,
        "simulations": len(results),
        "weakest": results[:5],
        "reached_decoy_count": sum(
            1 for r in results if r["reached_decoy"]),
        "blocked_count": sum(
            1 for r in results if r["blocked_at"] != "not_blocked"),
        "predicted_next": suggest_next(prof),
        "suggestion_basis": "rule_based",
        "policies": proposed_policies(results),
        "offline": True,
    }
