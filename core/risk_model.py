# -*- coding: utf-8 -*-
"""
نموذج الخطورة: Logistic Regression من scikit-learn.

البيانات التدريبية والاختبارية مولّدة صناعيًا (synthetic) ببذرة ثابتة،
ومجموعة الاختبار منفصلة تمامًا عن التدريب. الأرقام المعروضة في لوحة
الأدمن هي نتيجة التشغيل الفعلي، مع إفصاح صريح أنها بيانات وهمية.
قرار المنع يأخذه الكود (prevention.py)، لا النموذج اللغوي أبدًا.
"""
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score

FEATURE_NAMES = [
    "sensitive_cmds",    # أوامر تبحث عن بيانات حساسة
    "destructive_cmds",  # أوامر حذف/تدمير
    "sensitive_chat",    # طلبات حساسة في الشات
    "impersonation",     # انتحال شخصية المدير
    "failed_logins",     # محاولات دخول فاشلة
    "decoy_downloads",   # تنزيل ملفات الطُعم
    "suspicious_conns",  # اتصالات خارجية مشبوهة
    "exfil_kb",          # حجم البيانات الخارجة (KB)
    "admin_attempts",    # محاولات فتح مسار الإدارة
    "typo_cmds",         # أوامر خاطئة (سلوك بريء غالبًا)
]


def empty_features():
    return {name: 0 for name in FEATURE_NAMES}


def feature_vector(features):
    vec = []
    for name in FEATURE_NAMES:
        value = float(features.get(name, 0))
        if name == "exfil_kb":
            value = min(value, 500.0) / 50.0
        if name == "sensitive_chat":
            # محادثة واحدة ممتدة لا تُحسب مرتين: سقف 1 لطلبات الشات
            value = min(value, 1.0)
        vec.append(value)
    return vec


def _generate(rng, n_benign, n_attack):
    """جلسات صناعية: موظفون أبرياء ومهاجمون (15% منهم بطيء قليل الإشارات)."""
    rows, labels = [], []
    for _ in range(n_benign):
        rows.append([
            rng.poisson(0.3), 0, rng.poisson(0.2), 0, rng.poisson(0.4),
            0, rng.poisson(0.1), rng.uniform(0, 2), 0, rng.poisson(1.2),
        ])
        labels.append(0)
    for _ in range(n_attack):
        scale = 0.35 if rng.random() < 0.15 else 1.0  # مهاجم بطيء
        rows.append([
            rng.poisson(3.2 * scale), rng.poisson(0.7 * scale),
            rng.poisson(2.4 * scale),
            1 if rng.random() < 0.35 * scale else 0,
            rng.poisson(2.0 * scale), rng.poisson(1.4 * scale),
            rng.poisson(1.6 * scale), rng.uniform(0, 220) * scale,
            rng.poisson(0.5 * scale), rng.poisson(0.8),
        ])
        labels.append(1)
    return np.array(rows, dtype=float), np.array(labels)


class RiskModel:
    """يدرّب عند بدء التشغيل (سريع) ويحتفظ بمقاييس مجموعة الاختبار."""

    def __init__(self):
        x_train, y_train = _generate(np.random.default_rng(42), 500, 500)
        x_test, y_test = _generate(np.random.default_rng(2026), 250, 250)
        for x in (x_train, x_test):
            x[:, 7] = np.minimum(x[:, 7], 500.0) / 50.0
            x[:, 2] = np.minimum(x[:, 2], 1.0)  # سقف الشات كما في التشغيل
        self.model = LogisticRegression(max_iter=1000)
        self.model.fit(x_train, y_train)
        self.test_probs = self.model.predict_proba(x_test)[:, 1]
        self.test_labels = y_test
        self.train_size = len(y_train)
        self.test_size = len(y_test)
        self.metrics = self.metrics_at(0.75)

    def metrics_at(self, threshold):
        pred = (self.test_probs >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(self.test_labels, pred).ravel()
        return {
            "threshold": threshold,
            "precision": round(float(precision_score(
                self.test_labels, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(
                self.test_labels, pred, zero_division=0)), 4),
            "false_alarms": int(fp), "missed_attacks": int(fn),
            "true_positives": int(tp), "true_negatives": int(tn),
            "train_size": self.train_size, "test_size": self.test_size,
        }

    def what_if(self, thresholds=(0.4, 0.5, 0.6, 0.7, 0.75, 0.8, 0.9)):
        """«ماذا لو؟»: إنذارات كاذبة مقابل هجمات فايتة لكل حد منع."""
        return [self.metrics_at(t) for t in thresholds]

    def predict_risk(self, features):
        vec = np.array([feature_vector(features)], dtype=float)
        return float(self.model.predict_proba(vec)[0, 1])
