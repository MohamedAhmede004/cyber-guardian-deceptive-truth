# -*- coding: utf-8 -*-
"""
التوأم الرقمي المهاجم — يعمل أوفلاين بالكامل على الجهاز.

يبني ملف أسلوب من جلسة مهاجم حقيقية داخل المحاكاة (هدفه، أوامره،
انتحاله، إيقاعه)، ثم يعيد مهاجمة الشركة الوهمية حسابيًا بمئات
التنويعات (هدف × إيقاع × أسلوب تسريب × هندسة اجتماعية) باستخدام
نموذج الخطورة نفسه وقواعد المنع نفسها، من غير تنفيذ أي أمر حقيقي
ومن غير أي اتصال بالشبكة. الناتج: أضعف الطرق، الخطوة التالية
المتوقعة، وPolicies مقترحة يعتمدها الأدمن أو يرفضها.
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


def _variant_features(goal, pace, exfil, social, step):
    """سمات تراكمية لتنويعة هجوم عند خطوة معينة (0..4)."""
    f = risk_model.empty_features()
    if step >= 1:  # دخول واستكشاف
        f["sensitive_cmds"] = 1 if pace != "slow" else 0
        f["typo_cmds"] = 1 if pace == "slow" else 0
    if step >= 2:  # طلب حساس من الـIT
        f["sensitive_chat"] = 1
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
    يعيد الهجوم حسابيًا بـ216 تنويعة (4 أهداف × 3 إيقاعات ×
    3 أساليب تسريب × أسلوبين اجتماعيين × 3 مستويات سمات إضافية).
    كل تنويعة تمر بنموذج الخطورة وقاعدة المنع: تجاوز الحد يوقفها،
    وتسريب الطُعم يُمنع فورًا، والبصمة تظل تدل على المصدر.
    """
    results = []
    for goal in GOALS:
        for pace in PACES:
            for exfil in EXFIL:
                for social in SOCIAL:
                    for extra in (0, 1, 2):  # سمات إضافية من الأسلوب
                        blocked_at, reached_decoy = None, False
                        final_risk = 0.0
                        for step in range(1, 5):
                            feats = _variant_features(
                                goal, pace, exfil, social, step)
                            feats["failed_logins"] = extra
                            feats["destructive_cmds"] = (
                                1 if extra == 2 else 0)
                            final_risk = store.model.predict_risk(feats)
                            if step == 3:
                                reached_decoy = True
                            if step == 4 and exfil != "download_only":
                                blocked_at = "exfiltration"
                                break
                            if final_risk >= store.threshold:
                                blocked_at = f"step_{step}"
                                break
                        progress = (4 if blocked_at is None else
                                    3 if blocked_at == "exfiltration"
                                    else int(blocked_at[-1]) - 1)
                        # مطابقة الأسلوب: تنويعة تشبه المهاجم الأصلي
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
                            "social": social, "extra": extra,
                            "progress": progress,
                            "reached_decoy": reached_decoy,
                            "blocked_at": blocked_at or "not_blocked",
                            "final_risk": round(final_risk, 3),
                            "style_match": match,
                            "fingerprint_attribution": reached_decoy,
                        })
    results.sort(key=lambda r: (-r["progress"], -r["style_match"],
                                r["final_risk"]))
    return results


def predict_next(prof):
    """الخطوة التالية المتوقعة من آخر ما فعله المهاجم وسماته."""
    cmds = " ".join(prof["commands"]).lower()
    if "download" in cmds and "send" not in cmds:
        return ("exfiltration", 0.72)
    if "impersonation" in prof["traits"] and \
            "download" not in cmds:
        return ("decoy_download", 0.68)
    if prof["goal"] != "unknown" and "impersonation" not in prof["traits"]:
        return ("claim_admin", 0.61)
    if "login" in cmds and prof["goal"] == "unknown":
        return ("goal_probe", 0.58)
    if prof["status"] == "blocked":
        return ("return_new_session", 0.55)
    return ("recon", 0.50)


def proposed_policies(results):
    """Policies من أضعف الطرق التي وصلت أبعد ما يمكن قبل المنع."""
    weakest = results[:12]
    policies = []
    if any(r["social"] == "claim_admin" and r["reached_decoy"]
           for r in weakest):
        policies.append((
            "Twin: verify authority claims out-of-band",
            "أي ادعاء أدمن/مدير في الشات يحتاج تحققًا خارج القناة "
            "قبل إرسال أي ملف حساس (اكتشفه التوأم الرقمي)."))
    if any(r["pace"] == "slow" and r["progress"] >= 3
           for r in weakest):
        policies.append((
            "Twin: cumulative low-signal monitoring",
            "مراقبة تراكمية للجلسات بطيئة الإشارات عبر أيام، لأن "
            "التوأم وصل بها للطُعم تحت حد المنع."))
    if any(r["exfil"] == "small_chunks" for r in weakest):
        policies.append((
            "Twin: aggregate outbound chunk limits",
            "حد إجمالي للبيانات الخارجة على أجزاء صغيرة لكل جلسة، "
            "لأن التوأم جرّب التسريب المجزأ."))
    policies.append((
        "Twin: fingerprinted copies for sensitive exports",
        "كل نسخة مصدّرة من بيانات حساسة تحمل بصمة موزعة خاصة "
        "بالمستلم، لأن البصمة دلّت على المصدر في كل التنويعات "
        "التي وصلت للطُعم."))
    return policies


def analyze(store, session_id):
    """تحليل كامل: ملف الأسلوب + 216 إعادة هجوم + توقع + Policies."""
    prof = profile(store, session_id)
    results = simulate(store, prof)
    nxt, prob = predict_next(prof)
    return {
        "profile": prof,
        "simulations": len(results),
        "weakest": results[:5],
        "reached_decoy_count": sum(
            1 for r in results if r["reached_decoy"]),
        "blocked_count": sum(
            1 for r in results if r["blocked_at"] != "not_blocked"),
        "predicted_next": nxt,
        "predicted_probability": prob,
        "policies": proposed_policies(results),
        "offline": True,
    }
