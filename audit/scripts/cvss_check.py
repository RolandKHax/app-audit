# -*- coding: utf-8 -*-
"""Vérification du calcul CVSS v3.1 sur les vecteurs de référence, puis sur les 19 constats.

La source de vérité est `audit/findings_meta.json` : le script vérifie que chaque score
affiché correspond au vecteur officiel, et signale tout écart.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_lib import cvss31

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "findings_meta.json")

# Vecteurs de référence (calculatrice officielle FIRST) :
ref = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
}

ok = True


def compute(vector):
    m = dict(kv.split(":") for kv in vector.replace("CVSS:3.1/", "").split("/"))
    return cvss31(m["AV"], m["AC"], m["PR"], m["UI"], m["S"], m["C"], m["I"], m["A"])


print("--- Vecteurs de référence ---")
for vector, expected in ref.items():
    got = compute(vector)
    status = "OK" if got == expected else f"ÉCART (attendu {expected})"
    if got != expected:
        ok = False
    print(f"{vector:55s} -> {got} (ref {expected}) [{status}]")

with open(META, encoding="utf-8") as fh:
    data = json.load(fh)

print("\n--- Scores des 19 constats (source : findings_meta.json) ---")
for f in data["findings"]:
    vector = f["vector"]
    expected = float(f["cvss"])
    got = compute(vector)
    status = "OK" if abs(got - expected) < 0.05 else f"ÉCART (attendu {expected})"
    if abs(got - expected) >= 0.05:
        ok = False
    print(f"{f['id']:4s} {got:4.1f}  {f['severity']:<9s} {f['status']:<14s} {f['title']}")
    if status != "OK":
        print(f"     {status} — {vector}")

print("\nRéférence et scores cohérents :", ok)
sys.exit(0 if ok else 1)
