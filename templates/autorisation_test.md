# MODÈLE — Autorisation écrite pour un test d'audit / d'intrusion

À adapter, imprimer et faire signer AVANT tout test, même sur un laboratoire local.

## 1. Demandeur
- Nom : ____________________________________
- Établissement / formation : __________________________
- Encadrant / enseignant responsable : __________________

## 2. Cible de l'audit
- Nom des applications : OWASP Juice Shop v20.5.0 et OWASP crAPI
- Adresses / URLs : http://127.0.0.1:3000 (Juice Shop), http://127.0.0.1:8888 (crAPI) ; http://127.0.0.1:8025 (MailHog, réception des courriels de test uniquement)
- Environnement : laboratoires locaux dédiés, aucune donnée de production ; ports liés à localhost uniquement

## 3. Objectifs de l'audit
Évaluation de la sécurité de l'application et de ses API (injection SQL, contrôles d'accès BOLA/BFLA, JWT, SSRF, XXE, configuration, logique métier), dans le cadre du projet du module « Cybersécurité et audit de sécurité », sujet I.1 (Caido et Burp Suite).

## 4. Techniques autorisées
- Analyse statique et dynamique des requêtes/réponses HTTP (Burp Suite, Caido)
- Tests d'injection SQL, contournements d'authentification, contrôles d'accès objet, tests de tokens JWT
- Tests de déserialisation / XXE / SSRF sur les endpoints identifiés, avec callback SSRF local uniquement
- Tests de logique métier (panier, coupons, réinitialisation de mot de passe)
- Tests API crAPI contrôlés : authentification/JWT, autorisation objet/fonction, changement de numéro et, si autorisé, exposition de données ou mass assignment sur des comptes/objets de test
- Séries courtes de limitation de débit sur des comptes de test ; aucune charge ni DoS

## 5. Techniques INTERDITES
- Attaques par déni de service (DoS)
- Tests hors des périmètres `http://127.0.0.1:3000` et `http://127.0.0.1:8888` ; MailHog `http://127.0.0.1:8025` réservé aux courriels de test
- Tests de déni de service crAPI, tests de charge, services OAST externes, fournisseurs LLM ou toute autre cible non listée
- Atteinte à d'autres systèmes du réseau ou exfiltration de données réelles tierces

## 6. Période d'audit
Du _______________ au _______________

## 7. Restitution
Un rapport écrit sera remis à l'encadrant, comprenant : constats (avec scores CVSS v3.1), preuves (captures Burp/Caido), axes d'amélioration et préconisations de remédiation.

## 8. Signatures

Demandeur : __________________________  Date : ___________
Encadrant : __________________________  Date : ___________
Propriétaire de la cible (si différent) : __________________  Date : ___________

---
Ce modèle est fourni à titre indicatif dans `projet_audit/templates/autorisation_test.md`.
