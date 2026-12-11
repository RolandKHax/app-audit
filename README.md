# Projet d'audit — OWASP Juice Shop v20.5.0

**Audit des applications à l'aide de Caido et Burp Suite**  
Module « Cybersécurité et audit de sécurité » — Sujet I.1

---

## 1. En bref

| | |
|---|---|
| **Cible** | OWASP Juice Shop v20.5.0, `http://127.0.0.1:3000` |
| **Type** | Audit web/API, boîte grise, laboratoire local |
| **Période des preuves** | 2 décembre 2026 |
| **Version du package** | 1.1 — 10 décembre 2026 |
| **Constats** | 19 documentés : **16 confirmés**, **2 partiels** (F02, F11), **1 hypothèse** (F19), **1 contrôle négatif** (F20) |
| **Sévérités confirmées** | 2 critiques, 1 élevé, 13 moyens, 0 faible |

> **Honnêteté du décompte** : F02 (SQLi recherche) et F11 (SSRF) sont partiels ; F19 (coupon) est une hypothèse non confirmée. Ils sont exclus du décompte des vulnérabilités confirmées. Aucune capture Burp/Caido n'a été fabriquée : les preuves sont des fichiers HTTP bruts produits par les scripts Python, et les captures GUI restent à produire.

---

## 2. Livrables

| Livrable | Fichier | Description |
|---|---|---|
| **Rapport d'audit** | `rapport/rapport_audit.md` | Rapport complet : résumé exécutif, méthodologie, 19 constats, plan, conformité, limites, annexes |
| **Dossier théorique** | `theorique/dossier_theorique.md` | Concepts, proxy, Caido, Burp, référentiels, cadre légal, méthodologie |
| **Support de soutenance** | `soutenance/support_soutenance.md` | 18 diapositives + notes d'orateur + démo + questions probables |
| **Journal de test** | `audit/journal_tests.md` | 60 résultats, preuves R2/R3, correspondance constats ↔ preuves |
| **Fiches de constat** | `audit/findings/` | 20 fiches F01–F20 + `index.md` |
| **Grille de conformité** | `audit/grille_conformite.csv` / `.md` | Mapping OWASP/API/ASVS/WSTG/ISO/RGPD/PCI DSS |
| **Plan de remédiation** | `audit/plan_remediation.csv` / `.md` | Actions P1/P2/P3, responsables, échéances, vérification |
| **Lab reproductible** | `lab/docker-compose.yml`, `lab/README.md` | Juice Shop v20.5.0, port lié à `127.0.0.1` |
| **Walkthrough GUI** | `walkthrough/burp_caido_walkthrough.md` | Manipulations Burp/Caido et captures à produire |
| **Preuves brutes** | `audit/evidence/` | 73 fichiers T01–T12, R2_*, R3_* |
| **Scripts** | `audit/scripts/` | `run_audit.py`, `run2.py`, `run3.py`, `audit_lib.py`, `cvss_check.py`, `build_docs.py` |
| **Autorisation** | `templates/autorisation_test.md` | Modèle à compléter et signer |
| **Feuille de route** | `RESTE_A_FAIRE.md` | Ce qui reste à faire, avec commandes et payloads |

> **Formats** : chaque livrable principal est fourni en `.md` (source éditable) et `.pdf` (version finale). Le HTML intermédiaire n'est pas conservé ; le README et la feuille de route restent en Markdown, car GitHub les affiche directement.

---

## 3. Comment lire ce package

### Pour découvrir le projet

1. Lire le **résumé exécutif** du rapport (`rapport/rapport_audit.md`, début).
2. Regarder la **synthèse chiffrée** et le **tableau des constats** (sections 4.1 et 4.2).
3. Parcourir les **trois risques majeurs** (F01, F12, F03) et le plan P1/P2/P3.

### Pour comprendre la démarche

1. Lire le **dossier théorique** (`theorique/dossier_theorique.md`).
2. Lire la **méthodologie** du rapport (section 2).
3. Consulter le **journal de test** (`audit/journal_tests.md`) pour la traçabilité.

### Pour reproduire

1. Démarrer le lab : `cd lab && docker compose up -d`.
2. Vérifier `curl http://127.0.0.1:3000/` → `200`.
3. Lancer les scripts : `python3 audit/scripts/run_audit.py`, `run2.py`, `run3.py`.
4. Comparer avec `audit/evidence/`.

### Pour préparer la soutenance

1. Lire `soutenance/support_soutenance.md`.
2. Choisir une démo : F01 (Repeater) ou F05 (deux sessions A/B).
3. Préparer un repli si le lab ne démarre pas : montrer les preuves brutes.

---

## 4. Structure du dossier

```text
projet_audit/
├── README.md                        ← ce fichier
├── RESTE_A_FAIRE.md                 ← feuille de route
├── rapport/
│   └── rapport_audit.md             ← rapport complet
├── theorique/
│   └── dossier_theorique.md         ← dossier théorique
├── soutenance/
│   └── support_soutenance.md        ← support de soutenance
├── audit/
│   ├── findings/                    ← 20 fiches + index
│   ├── evidence/                    ← preuves HTTP brutes
│   ├── scripts/                     ← scripts Python
│   ├── journal_tests.md             ← journal consolidé
│   ├── grille_conformite.csv/.md    ← conformité
│   ├── plan_remediation.csv/.md     ← remédiation
│   └── findings_meta.json           ← métadonnées canoniques
├── lab/
│   ├── docker-compose.yml           ← Juice Shop v20.5.0
│   └── README.md                    ← démarrage/arrêt
├── walkthrough/
│   └── burp_caido_walkthrough.md    ← rejeu GUI
├── templates/
│   ├── autorisation_test.md         ← à signer
│   └── rapport_audit.md             ← modèle
└── captures/                        ← à remplir par l'auditeur
```

---

## 5. Statuts utilisés

| Statut | Définition | Exemple |
|---|---|---|
| **Confirmé** | Preuve serveur non ambiguë, impact démontré | F01, F05, F10, F12 |
| **Partiel** | Vecteur démontré, impact non finalisé | F02 (SQLi sans extraction), F11 (SSRF sans callback) |
| **Non confirmé** | Test invalide ou hypothèse non reproduite | F19 (code coupon invalide) |
| **Contrôle négatif** | Absence de vulnérabilité sur le vecteur testé | F20 (TRACE, XSS commentaires) |

---

## 6. Chiffres clés

| Sévérité (CVSS v3.1) | Confirmés | Partiels | Hypothèse | Total |
|---|---:|---:|---:|---:|
| Critique | 2 | 0 | 0 | 2 |
| Élevé | 1 | 1 | 0 | 2 |
| Moyen | 13 | 1 | 1 | 15 |
| Faible | 0 | 0 | 0 | 0 |
| **Total** | **16** | **2** | **1** | **19** |

**Top 3** : F01 SQLi d'authentification (9.8), F12 reset de mot de passe (9.1), F03 JWT `alg=none` (8.2).

---

## 7. Prérequis et reproductibilité

- Docker Engine/Desktop + Docker Compose v2.
- Python 3 avec `requests` (`python3 -m pip install requests`).
- Pour régénérer les PDF : `markdown` et `weasyprint` (`python3 -m pip install markdown weasyprint`), puis `python3 audit/scripts/build_docs.py`. Le HTML intermédiaire n'est plus conservé : seuls les `.md` et `.pdf` sont versionnés.
- Burp Suite Community et/ou Caido pour le rejeu GUI.

Le lab est **strictement local** : `127.0.0.1:3000`. Ne jamais l'exposer sur le réseau.

---

## 8. Limites connues

- Le lab n'était pas disponible lors de la revue finale (Docker arrêté, port 3000 fermé) : les preuves n'ont pas été rejouées le 10 décembre 2026.
- Les captures Burp/Caido ne sont pas encore produites.
- F02, F11 et F19 ne sont pas confirmés.
- Le re-test après remédiation n'a pas été réalisé.
- crAPI n'a pas été audité.

Voir `RESTE_A_FAIRE.md` pour la liste actionnable.

---

## 9. Version et contact

| | |
|---|---|
| **Version** | 1.1 — 10 décembre 2026 |
| **Auteur** | `[Nom Prénom]` |
| **Établissement** | `[Établissement]` |
| **Encadrant** | `[Nom de l'encadrant]` |

*Package pédagogique. Les preuves sont synthétiques et proviennent d'un laboratoire local ; aucune donnée de production n'a été utilisée.*
