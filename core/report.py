# -*- coding: utf-8 -*-
"""
تقرير قابل للتنزيل من لوحة الأدمن، باللغة المختارة (عربي/إنجليزي).
التقرير صريح أن الشبكة والجهاز والمنع محاكاة وأن بيانات النموذج وهمية.
"""
import html

TEXT = {
    "ar": {
        "title": "تقرير Cyber Guardian — الحقيقة المزيفة",
        "note": "محاكاة تدريبية: كل البيانات والشركة وهمية، والشبكة "
                "والجهاز والمنع محاكاة، ونموذج الخطورة متدرب على بيانات وهمية.",
        "sessions": "الجلسات", "alerts": "التنبيهات", "ml": "نموذج الخطورة",
        "policies": "السياسات", "session": "جلسة", "goal": "الهدف",
        "risk": "الخطورة", "status": "الحالة", "device": "الجهاز",
        "precision": "الدقة Precision", "recall": "الاسترجاع Recall",
        "false": "إنذارات كاذبة", "missed": "هجمات فايتة",
        "train": "حجم التدريب", "test": "حجم الاختبار المنفصل",
    },
    "en": {
        "title": "Cyber Guardian — Deceptive Truth report",
        "note": "Training simulation: all data and the company are fake, "
                "network/device/prevention are simulated, and the risk "
                "model is trained on synthetic data.",
        "sessions": "Sessions", "alerts": "Alerts", "ml": "Risk model",
        "policies": "Policies", "session": "Session", "goal": "Goal",
        "risk": "Risk", "status": "Status", "device": "Device",
        "precision": "Precision", "recall": "Recall",
        "false": "False alarms", "missed": "Missed attacks",
        "train": "Train size", "test": "Held-out test size",
    },
}


def build_report(store, lang="ar"):
    t = TEXT.get(lang, TEXT["ar"])
    direction = "rtl" if lang == "ar" else "ltr"
    sessions = store.all_sessions()
    alerts = store.alerts_all(50)
    metrics = store.model.metrics
    policies = store.policies()

    def esc(value):
        return html.escape(str(value))

    session_rows = "".join(
        f"<tr><td>{esc(s['label'])}</td><td>{esc(s['username'])}</td>"
        f"<td>{esc(s['goal'])}</td><td>{s['risk']:.0%}</td>"
        f"<td>{esc(s['status'])}</td><td>{esc(s['device_state'])}</td></tr>"
        for s in sessions) or "<tr><td colspan='6'>-</td></tr>"
    alert_rows = "".join(
        f"<tr><td>{esc(a['label'] or '-')}</td><td>{esc(a['level'])}</td>"
        f"<td>{esc(a['message'])}</td><td>{esc(a['ts'])}</td></tr>"
        for a in alerts) or "<tr><td colspan='4'>-</td></tr>"
    policy_rows = "".join(
        f"<tr><td>{esc(p['name'])}</td><td>{esc(p['status'])}</td></tr>"
        for p in policies)

    return f"""<!DOCTYPE html>
<html lang="{lang}" dir="{direction}"><head><meta charset="utf-8">
<title>{esc(t['title'])}</title>
<style>body{{font-family:Tahoma,Arial,sans-serif;margin:32px;color:#1c2422}}
table{{border-collapse:collapse;width:100%;margin:12px 0 28px}}
th,td{{border:1px solid #bfc9c5;padding:7px 10px;text-align:start}}
th{{background:#eff5f2}}.note{{background:#fef3c7;padding:12px;border-radius:8px}}
</style></head><body>
<h1>{esc(t['title'])}</h1>
<p class="note">{esc(t['note'])}</p>
<h2>{esc(t['sessions'])}</h2>
<table><tr><th>{esc(t['session'])}</th><th>user</th><th>{esc(t['goal'])}</th>
<th>{esc(t['risk'])}</th><th>{esc(t['status'])}</th><th>{esc(t['device'])}</th></tr>
{session_rows}</table>
<h2>{esc(t['alerts'])}</h2>
<table><tr><th>{esc(t['session'])}</th><th>level</th><th>message</th><th>time</th></tr>
{alert_rows}</table>
<h2>{esc(t['ml'])}</h2>
<table>
<tr><th>{esc(t['precision'])}</th><td>{metrics['precision']:.3f}</td></tr>
<tr><th>{esc(t['recall'])}</th><td>{metrics['recall']:.3f}</td></tr>
<tr><th>{esc(t['false'])}</th><td>{metrics['false_alarms']}</td></tr>
<tr><th>{esc(t['missed'])}</th><td>{metrics['missed_attacks']}</td></tr>
<tr><th>{esc(t['train'])}</th><td>{metrics['train_size']}</td></tr>
<tr><th>{esc(t['test'])}</th><td>{metrics['test_size']}</td></tr>
</table>
<h2>{esc(t['policies'])}</h2>
<table>{policy_rows}</table>
</body></html>"""
