# Projet d'audit — OWASP Juice Shop et crAPI

**Audit des applications à l'aide de Caido et Burp Suite**  
Module « Cybersécurité et audit de sécurité » — Sujet I.1

---

## 1. En bref

| | |
|---|---|
| **Cibles** | OWASP Juice Shop v20.5.0 (`http://127.0.0.1:3000`) et OWASP crAPI (`http://127.0.0.1:8888` ; MailHog `http://127.0.0.1:8025`) |
| **Type** | Audit web/API, boîte grise, laboratoire local |
| **Période des preuves** | 2–13 décembre 2026 |
| **Version du package** | 1.3 — 13 décembre 2026 |
| **Constats Juice Shop** | 19 documentés : **16 confirmés**, **3 partiels** (F02, F10, F11), **0 hypothèse**, **1 contrôle négatif** (F20). |
| **Constat crAPI** | CAPI-01 BOLA sur la localisation d'un véhicule, confirmé selon la comparaison A/B rapportée |
| **Auteurs** | Chafiq Boulghallat et KPADENOU Kossi Roland |
| **Sévérités confirmées** | 2 critiques, 1 élevé, 13 moyens, 0 faible |

> **Honnêteté du décompte** : les décomptes F01–F20 concernent uniquement Juice Shop. F02/F10/F11 sont partiels et exclus des constats confirmés ; F19 est confirmé par l'application du coupon dérivé avec une remise de 10 %. crAPI est rapportée séparément : CAPI-01 est confirmé selon les comptes A/B déclarés par l'auditeur. Les preuves crAPI d'origine restent privées tant qu'elles ne sont pas anonymisées.

---

## 2. Livrables

| Livrable | Fichier | Description |
|---|---|---|
| **Rapport final** | `rapport/rapport_audit.tex` / `rapport/rapport_audit.pdf` | Version LaTeX finale, compatible Overleaf ; résumé, périmètre, constats, crAPI, remédiation et limites |
| **Notes de travail du rapport** | `rapport/rapport_audit.md` | Dossier détaillé de travail et référentiel des preuves ; le PDF final est produit depuis le `.tex` |
| **Dossier théorique** | `theorique/dossier_theorique.md` | Concepts, proxy, Caido, Burp, référentiels, cadre légal, méthodologie |
| **Support de soutenance** | `soutenance/support_soutenance.tex` / `soutenance/support_soutenance.pdf` | Diaporama Beamer final, 16:9, compatible Overleaf |
| **Journal de test** | `audit/journal_tests.md` | 60 résultats, preuves R2/R3, correspondance constats ↔ preuves |
| **Fiches de constat** | `audit/findings/` | 20 fiches F01–F20 + `index.md` |
| **Constats crAPI** | `audit/crapi/findings/` | CAPI-01 BOLA sur la localisation d'un véhicule; les autres tests et limites sont au journal |
| **Grille de conformité** | `audit/grille_conformite.csv` / `.md` | Mapping OWASP/API/ASVS/WSTG/ISO/RGPD/PCI DSS |
| **Plan de remédiation** | `audit/plan_remediation.csv` / `.md` | Actions P1/P2/P3, responsables, échéances, vérification |
| **Labs reproductibles** | `lab/docker-compose.yml`, `lab/README.md`, `lab/crapi/README.md` | Juice Shop et procédure de démarrage crAPI, ports liés à `127.0.0.1` |
| **Walkthrough GUI** | `walkthrough/burp_caido_walkthrough.md` | Manipulations Burp/Caido et captures à produire |
| **Preuves brutes** | `audit/evidence/` | Échanges HTTP T01–T12, R2_*, R3_*; jetons remplacés par des marqueurs |
| **Scripts** | `audit/scripts/` | `run_audit.py`, `run2.py`, `run3.py`, `audit_lib.py`, `cvss_check.py`, `build_docs.py` |
| **Autorisation** | `templates/autorisation_test.md` | Modèle à valider et signer avant tout nouveau test |
| **Feuille de route** | `RESTE_A_FAIRE.md` | Vérifications restantes avant la remise finale |

> **Compilation LaTeX** : depuis `rapport/`, exécuter `pdflatex -interaction=nonstopmode rapport_audit.tex` deux fois ; depuis `soutenance/`, exécuter `pdflatex -interaction=nonstopmode support_soutenance.tex`. Sur Overleaf, téléverser le dépôt en conservant les dossiers `captures/`, `rapport/` et `soutenance/`, puis compiler ces deux fichiers avec pdfLaTeX. Les PDF sont déjà générés.

---

## 3. Comment lire ce package

### Pour découvrir le projet

1. Lire le **résumé exécutif** du rapport (`rapport/rapport_audit.pdf` ou `rapport/rapport_audit.tex`).
2. Regarder la **synthèse chiffrée** et le **tableau des constats** (sections 4.1 et 4.2).
3. Parcourir les **trois risques majeurs** (F01, F12, F03) et le plan P1/P2/P3.

### Pour comprendre la démarche

1. Lire le **dossier théorique** (`theorique/dossier_theorique.md`).
2. Lire la **méthodologie** du rapport (section 2).
3. Consulter le **journal de test** (`audit/journal_tests.md`) pour la traçabilité.

### Pour reproduire

1. Après validation/signature de l'autorisation, démarrer Juice Shop selon `lab/README.md` et crAPI selon `lab/crapi/README.md`.
2. Vérifier les interfaces locales Juice Shop (port 3000) et crAPI (port 8888).
3. Les scripts `audit/scripts/run_audit.py`, `run2.py` et `run3.py` rejouent les tests Juice Shop uniquement.
4. Comparer les résultats Juice Shop avec `audit/evidence/` ; consigner les tests crAPI dans un journal et des preuves séparés.

### Pour préparer la soutenance

1. Présenter `soutenance/support_soutenance.pdf` ; modifier la source `soutenance/support_soutenance.tex`.
2. Choisir une démo : F01 (Repeater) ou F05 (deux sessions A/B).
3. Préparer un repli si le lab ne démarre pas : montrer les preuves brutes.

---

## 4. Structure du dossier

```text
projet_audit/
├── README.md                        ← ce fichier
├── RESTE_A_FAIRE.md                 ← feuille de route
├── rapport/
│   ├── rapport_audit.tex            ← source LaTeX du rapport final
│   ├── rapport_audit.pdf            ← rapport final
├── theorique/
│   └── dossier_theorique.md         ← dossier théorique
├── soutenance/
│   ├── support_soutenance.tex      ← source Beamer du support
│   └── support_soutenance.pdf      ← support final
├── audit/
│   ├── crapi/
│   │   ├── journal_crapi.md          ← résultats et limites de la campagne crAPI
│   │   └── findings/                 ← fiches crAPI confirmées
│   ├── findings/                    ← 20 fiches + index
│   ├── evidence/                    ← preuves HTTP brutes
│   ├── scripts/                     ← scripts Python
│   ├── journal_tests.md             ← journal consolidé
│   ├── grille_conformite.csv/.md    ← conformité
│   ├── plan_remediation.csv/.md     ← remédiation
│   └── findings_meta.json           ← métadonnées canoniques
├── lab/
│   ├── docker-compose.yml           ← Juice Shop v20.5.0
│   ├── README.md                    ← périmètre et opérations Juice Shop
│   └── crapi/README.md              ← installation et audit crAPI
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
| **Confirmé** | Preuve serveur non ambiguë, impact démontré | F01, F05, F12 |
| **Partiel / à réconcilier** | Indice ou preuve antérieure non reproduite dans le runtime actuel | F02 (SQLi sans extraction), F10 (ancienne preuve XXE non reproduite en Burp), F11 (SSRF sans callback) |
| **Non confirmé** | Aucun constat dans cette catégorie après les preuves GUI récentes | — |
| **Contrôle négatif** | Absence de vulnérabilité sur le vecteur testé | F20 (TRACE, XSS commentaires) |

---

## 6. Chiffres clés

| Sévérité (CVSS v3.1) | Confirmés | Partiels | Hypothèse | Total |
|---|---:|---:|---:|---:|
| Critique | 2 | 0 | 0 | 2 |
| Élevé | 1 | 1 | 0 | 2 |
| Moyen | 13 | 2 | 0 | 15 |
| Faible | 0 | 0 | 0 | 0 |
| **Total** | **16** | **3** | **0** | **19** |

**Top 3** : F01 SQLi d'authentification (9.8), F12 reset de mot de passe (9.1), F03 JWT `alg=none` (8.2).

---

## 7. Prérequis et reproductibilité

- Docker Engine/Desktop + Docker Compose v2.
- Python 3 avec `requests` (`python3 -m pip install requests`).
- Pour compiler le rapport et le support : pdfLaTeX (voir les commandes de compilation ci-dessus). `audit/scripts/build_docs.py` génère les PDF des annexes Markdown ; il ne remplace pas les deux PDF LaTeX principaux.
- Burp Suite Community et Caido pour le rejeu GUI du projet.

Les deux laboratoires doivent rester **strictement locaux** : Juice Shop `127.0.0.1:3000` et crAPI `127.0.0.1:8888`. MailHog `127.0.0.1:8025` sert uniquement aux courriels de test. Le Compose crAPI peut publier d'autres interfaces sur localhost ; elles restent hors Scope et ne doivent pas être testées sans ajout explicite à l'autorisation.

---

## 8. Limites connues

- Le lab n'était pas disponible lors de la revue finale (Docker arrêté, port 3000 fermé) : les preuves n'ont pas été rejouées le 10 décembre 2026.
- Une sélection de captures expurgées est archivée dans `captures/`; les originaux PNG sont exclus du dépôt.
- F02, F10 et F11 restent partiels ou à réconcilier ; F19 est maintenant confirmé par la réponse `discount: 10`.
- Le re-test après remédiation n'a pas été réalisé.
- La campagne crAPI a une portée limitée aux routes consignées dans `audit/crapi/journal_crapi.md`; mass assignment et rate limiting restent à tester.

Voir `RESTE_A_FAIRE.md` pour la liste actionnable.

---

## 9. Version et contact

| | |
|---|---|
| **Version** | 1.3 — 13 décembre 2026 |
| **Auteurs** | Chafiq Boulghallat et KPADENOU Kossi Roland |
| **Établissement** | Université Sultan Moulay Slimane — ENSA Béni Mellal, filière IACS |
| **Encadrant** | Pr. Abdelhadi Zinneddine |

*Package pédagogique. Les preuves sont synthétiques et proviennent d'un laboratoire local ; aucune donnée de production n'a été utilisée.*
