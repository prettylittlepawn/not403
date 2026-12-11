"""CVSS 3.1 base score calculator (and severity band)."""
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x):
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000
    return (math.floor(i / 10000) + 1) / 10


def base_score(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H"):
    """Compute CVSS 3.1 base score. pr: N/L/H (scope-aware)."""
    iss = 1 - ((1 - CIA[c]) * (1 - CIA[i]) * (1 - CIA[a]))
    if s == "U":
        impact = 6.42 * iss
        pr_w = {"N": 0.85, "L": 0.62, "H": 0.27}[pr]
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        pr_w = {"N": 0.85, "L": 0.68, "H": 0.50}[pr]
    exploit = 8.22 * AV[av] * AC[ac] * pr_w * UI[ui]
    if impact <= 0:
        return 0.0
    return _roundup(min(impact + exploit, 10) if s == "U" else min(1.08 * (impact + exploit), 10))


def band(score):
    if score == 0: return "none"
    if score < 4.0: return "low"
    if score < 7.0: return "medium"
    if score < 9.0: return "high"
    return "critical"
