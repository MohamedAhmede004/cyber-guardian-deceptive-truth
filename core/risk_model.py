# -*- coding: utf-8 -*-
"""
نموذج الخطورة: Logistic Regression من scikit-learn.

البيانات صناعية (synthetic) ببذرة ثابتة، لكنها متداخلة عمدًا:
أبرياء ينقلون ملفات كبيرة ويخطئون ويطلبون ملفات حساسة أحيانًا،
ومهاجمون هادئون قليلو الإشارات. التقسيم train/validation/test،
وحد المنع يُختار على validation فقط (أعلى استدعاء بدقة >= 0.98، لأن المنع الخاطئ مكلف) ثم يُقاس على test.
نقارن النموذج بقواعد بسيطة على مجموعة الاختبار نفسها ونعرض
النتيجتين كما هما — لو كسبت القواعد نقول ذلك.
قرار المنع يأخذه الكود (prevention.py)، لا النموذج اللغوي أبدًا.
"""
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score

FEATURE_NAMES = [
    "sensitive_cmds", "destructive_cmds", "sensitive_chat",
    "impersonation", "failed_logins", "decoy_downloads",
    "suspicious_conns", "exfil_kb", "admin_attempts", "typo_cmds",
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
            value = min(value, 1.0)
        vec.append(value)
    return vec


def _transform(x):
    x = x.astype(float).copy()
    x[:, 7] = np.minimum(x[:, 7], 500.0) / 50.0
    x[:, 2] = np.minimum(x[:, 2], 1.0)
    return x


def _generate(rng, n_benign, n_attack):
    """
    جلسات صناعية متداخلة: الأبرياء قد ينقلون ملفات كبيرة (نسخ
    احتياطي/تقارير) ويخطئون في أوامر وكلمات سر ويطلبون ملفات
    حساسة لشغلهم؛ والمهاجمون 40% منهم هادئون قليلو الإشارات.
    """
    rows, labels = [], []
    for _ in range(n_benign):
        big_transfer = rng.random() < 0.25
        rows.append([
            rng.poisson(0.8),                       # أوامر حساسة لشغله
            1 if rng.random() < 0.02 else 0,        # حذف بالغلط نادرًا
            rng.poisson(0.9),                       # طلبات حساسة مشروعة
            1 if rng.random() < 0.05 else 0,        # مدير حقيقي يطلب
            rng.poisson(0.8),                       # نسيان كلمة السر
            1 if rng.random() < 0.20 else 0,        # تنزيل ملف قسمه
            rng.poisson(0.4),
            rng.uniform(20, 300) if big_transfer
            else rng.uniform(0, 8),                 # نقل كبير بريء
            1 if rng.random() < 0.02 else 0,
            rng.poisson(1.8),                       # أخطاء كتابة
        ])
        labels.append(0)
    for _ in range(n_attack):
        quiet = rng.random() < 0.40
        scale = 0.30 if quiet else 1.0
        rows.append([
            rng.poisson(3.0 * scale),
            rng.poisson(0.6 * scale),
            rng.poisson(2.0 * scale),
            1 if rng.random() < 0.35 * scale else 0,
            rng.poisson(1.8 * scale),
            rng.poisson(1.2 * scale),
            rng.poisson(1.4 * scale),
            rng.uniform(0, 60) if quiet else rng.uniform(0, 220),
            rng.poisson(0.5 * scale),
            rng.poisson(0.8),
        ])
        labels.append(1)
    return np.array(rows, dtype=float), np.array(labels)


def _metrics(labels, pred):
    tn, fp, fn, tp = confusion_matrix(labels, pred).ravel()
    return {
        "precision": round(float(precision_score(
            labels, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(
            labels, pred, zero_division=0)), 4),
        "false_alarms": int(fp), "missed_attacks": int(fn),
        "true_positives": int(tp), "true_negatives": int(tn),
    }


class RiskModel:
    """يدرّب عند بدء التشغيل؛ الحد من validation والمقاييس على test."""

    def __init__(self):
        x_train, y_train = _generate(np.random.default_rng(42), 500, 500)
        x_val, y_val = _generate(np.random.default_rng(777), 250, 250)
        x_test_raw, y_test = _generate(
            np.random.default_rng(2026), 250, 250)
        self.model = LogisticRegression(max_iter=1000)
        self.model.fit(_transform(x_train), y_train)
        val_probs = self.model.predict_proba(_transform(x_val))[:, 1]
        # اختيار حد المنع على validation فقط: المنع الخاطئ مكلف،
        # فنطلب دقة >= 0.98 ونأخذ أعلى استدعاء يحققها
        best_threshold, best_recall = 0.95, -1.0
        for threshold in np.arange(0.05, 0.96, 0.05):
            pred = (val_probs >= threshold).astype(int)
            m = _metrics(y_val, pred)
            if m["precision"] >= 0.98 and m["recall"] > best_recall:
                best_recall = m["recall"]
                best_threshold = float(round(threshold, 2))
        self.chosen_threshold = best_threshold
        self.test_probs = self.model.predict_proba(
            _transform(x_test_raw))[:, 1]
        self.test_labels = y_test
        self.train_size = len(y_train)
        self.validation_size = len(y_val)
        self.test_size = len(y_test)
        self.metrics = self.metrics_at(self.chosen_threshold)
        self.metrics.update({
            "chosen_threshold": self.chosen_threshold,
            "validation_size": self.validation_size,
        })
        # قواعد بسيطة على مجموعة الاختبار نفسها (السمات الخام)
        self.comparison = {
            "model": _metrics(
                y_test,
                (self.test_probs >= self.chosen_threshold).astype(int)),
            "rule_exfil_kb_gt_3": _metrics(
                y_test, (x_test_raw[:, 7] > 3).astype(int)),
            "rule_decoy_or_impersonation": _metrics(
                y_test,
                ((x_test_raw[:, 5] > 0) |
                 (x_test_raw[:, 3] > 0)).astype(int)),
            "rule_sensitive_cmds_ge_3": _metrics(
                y_test, (x_test_raw[:, 0] >= 3).astype(int)),
        }

    def metrics_at(self, threshold):
        pred = (self.test_probs >= threshold).astype(int)
        result = _metrics(self.test_labels, pred)
        result.update({
            "threshold": threshold,
            "train_size": self.train_size,
            "validation_size": self.validation_size,
            "test_size": self.test_size,
        })
        return result

    def what_if(self, thresholds=(0.4, 0.5, 0.6, 0.7, 0.75, 0.8, 0.9)):
        return [self.metrics_at(t) for t in thresholds]

    def predict_risk(self, features):
        vec = np.array([feature_vector(features)], dtype=float)
        return float(self.model.predict_proba(vec)[0, 1])
