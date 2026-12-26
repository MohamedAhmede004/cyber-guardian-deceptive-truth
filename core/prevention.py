# -*- coding: utf-8 -*-
"""
قرار المنع — من الكود فقط، لا من النموذج اللغوي أبدًا.

يُقفل جلسة المهاجم نفسها فقط ويُعزل جهازه الوهمي عند:
- تجاوز خطورة الجلسة حد المنع (افتراضيًا 75%)، أو
- محاولة إرسال ملف طُعم لعنوان خارجي، أو
- تجاوز مجموع البيانات الخارجة حد التسريب المجزأ (30KB).
كل المنع والعزل محاكاة مسجلة، لا يمس أي جهاز أو شبكة حقيقية.
الموظف البريء لا يُقفل بسبب الخطورة وحدها.
"""
import json

from . import intent

EXFIL_LIMIT_BYTES = 30 * 1024  # حد مجموع البيانات الخارجة


def block_session(store, session_id, reason):
    """يقفل الجلسة نفسها فقط ويعزل الجهاز الوهمي ويسجل كل شيء."""
    sess = store.get_session(session_id)
    if not sess or sess["status"] == "blocked":
        return False
    store.update_session(session_id, status="blocked",
                         device_state="isolated", blocked_reason=reason)
    store.event(session_id, "prevention",
                f"Session blocked and fake device isolated: {reason}",
                intent.MITRE["prevention"])
    store.alert(session_id, "critical",
                f"Session {sess['label']} blocked and device isolated "
                f"(simulated): {reason}")
    return True


def evaluate_risk(store, session_id):
    """بعد كل فعل: لو تجاوزت الخطورة الحد نقفل (غير الموظفين فقط)."""
    sess = store.get_session(session_id)
    if not sess or sess["status"] == "blocked" or sess["kind"] == "employee":
        return False
    if sess["risk"] >= store.threshold:
        return block_session(
            store, session_id,
            f"risk {sess['risk']:.0%} reached threshold "
            f"{store.threshold:.0%}")
    return False


def exfiltrate(store, session_id, destination, nbytes, is_decoy_file):
    """
    محاولة إرسال بيانات لخارج. يرجع (blocked, total_out_bytes).
    ملف الطُعم يُمنع فورًا؛ الأجزاء الصغيرة تُرصد من المجموع.
    """
    sess = store.get_session(session_id)
    total = sess["total_out_bytes"] + int(nbytes)
    store.update_session(session_id, total_out_bytes=total)
    store.bump(session_id, "suspicious_conns")
    store.bump(session_id, "exfil_kb", int(nbytes) / 1024.0)
    store.event(session_id, "network", json.dumps({
        "destination": destination, "bytes_out": int(nbytes),
        "suspicious": True,
        "note": "decoy file" if is_decoy_file else "outbound transfer",
    }), intent.MITRE["exfiltration"] if is_decoy_file
        else intent.MITRE["small_chunks"])
    store.update_risk(session_id)

    if is_decoy_file:
        store.alert(session_id, "critical",
                    "Exfiltration attempt blocked (simulated)")
        block_session(store, session_id,
                      "Exfiltration attempt to external address")
        return True, total
    if total > EXFIL_LIMIT_BYTES:
        store.alert(session_id, "critical",
                    "Split exfiltration detected by cumulative outbound "
                    f"data ({total} bytes) and blocked (simulated)")
        block_session(store, session_id,
                      "Cumulative outbound data limit exceeded")
        return True, total
    return False, total
