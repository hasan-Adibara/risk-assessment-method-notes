#!/usr/bin/env python3
# LAB-ONLY: adjudicates a risk register you build yourself (fixture in the
# lab). No scanning, no exploitation -- this is the evidence half of risk
# assessment, the part that decides whether a scored entry is still anchored
# to something that moves or is just filing.
#
# What it proves: likelihood evidence and score half-life are computable.
# Each register row carries trigger evidence (exploitation observed, public
# code, technique prevalence), a last-revalidated date, and a half-life by
# risk class. The script re-derives likelihood from the evidence, flags rows
# whose score has decayed past half-life, and prints the re-assessment queue.
#
# Expected output shape:
#   [reval ] R-014 web-rce  evidence 3/3  likelihood HIGH  was MEDIUM -> raise
#   [decay ] R-007 vpn-weak-cipher  last revalidated 195d ago, half-life 90d
#             -> STALE (re-anchor or retire the score)
#   [queue ] 5 rows: 1 raise, 1 lower, 1 stale, 2 current

import sys
from datetime import date, datetime

# Half-life in days per risk class. Fast-moving classes rot fastest: a public
# RCE chain's likelihood decays on disclosure cycles, an architecture flaw
# holds until the architecture changes.
HALF_LIVES = {
    "web-rce": 60,
    "vpn-weak-cipher": 90,
    "architecture-flaw": 365,
    "policy-gap": 180,
}

# Evidence weights: exploitation observed dominates, prevalence is the floor.
WEIGHTS = {"exploited": 3, "public-code": 2, "prevalent": 1}


def likelihood(score):
    if score >= 5:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    return "LOW"


def parse_register(path):
    """Fixture CSV: id,name,class,base_score,exploited,public-code,prevalent,
    last-revalidated (ISO date)."""
    rows = []
    for line in open(path, encoding="ascii"):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("id,"):
            continue
        f = [x.strip() for x in line.split(",")]
        rows.append({
            "id": f[0], "name": f[1], "class": f[2], "base": float(f[3]),
            "exploited": f[4] == "yes", "public-code": f[5] == "yes",
            "prevalent": f[6] == "yes", "revalidated": f[7],
        })
    return rows


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "register.csv"
    rows = parse_register(path)
    counts = {"raise": 0, "lower": 0, "stale": 0, "current": 0}
    today = date.today()
    for r in rows:
        score = sum(WEIGHTS[k] for k in ("exploited", "public-code",
                                         "prevalent") if r[k])
        delta = "current" if score == r["base"] else (
            "raise" if score > r["base"] else "lower")
        new = likelihood(max(score, r["base"]))
        old = likelihood(r["base"])
        days = (today - datetime.strptime(r["revalidated"],
                "%Y-%m-%d").date()).days
        half = HALF_LIVES.get(r["class"], 365)
        if days > half:
            counts["stale"] += 1
            print("[decay ] %s %s  last revalidated %dd ago, half-life %dd"
                  % (r["id"], r["name"], days, half))
            print("          -> STALE (re-anchor or retire the score)")
        else:
            counts[delta] += 1
            if delta in ("raise", "lower"):
                print("[reval ] %s %s  evidence %d/3  likelihood %s  base %s"
                      " -> %s" % (r["id"], r["name"], score, new, old,
                                  delta))
            else:
                print("[ok    ] %s %s  evidence %d/3  likelihood %s holds"
                      % (r["id"], r["name"], score, new))
    print("[queue ] %d rows: %d raise, %d lower, %d stale, %d current" % (
        len(rows), counts["raise"], counts["lower"], counts["stale"],
        counts["current"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
