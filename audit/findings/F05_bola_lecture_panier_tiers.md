# F05 — Contrôle d'accès défaillant : panier et annuaire des comptes

**Risque** : Lecture du panier d'un tiers et énumération de tous les comptes par un client authentifié  
**CWE** : CWE-639 (Contrôle d'accès direct par clé insuffisant — BOLA) ; CWE-285 (Autorisation incorrecte — BFLA)  
**Référentiels** : OWASP Top 10 2025 — A01 Broken Access Control ; OWASP API Top 10 2023 — API1 Broken Object Level Authorization (BOLA), API5 Broken Function Level Authorization (BFLA) ; ASVS 5.0 — V8.2 General Authorization Design, V8.3 Operation Level Authorization ; WSTG 4.2 — WSTG-ATHZ-02, WSTG-ATHZ-04
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N — **6.5 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T05_bola_panier_d_un_autre_utilisateur.txt`, `audit/evidence/T05_bola_lecture_article_panier.txt`, `audit/evidence/T05_bola_fiche_utilisateur.txt`, `audit/evidence/T05_bfla_liste_des_utilisateurs.txt`, `audit/evidence/R2_10_jeton_apres_logout.txt`

## Constat

Le contrôle d'accès est vérifié au niveau de l'authentification, mais pas au niveau de l'objet ni de la fonction. Deux sous-constats ont été reproduits avec un compte client A (id 27, rôle `customer`) :

- **F05.1 — BOLA sur les paniers** : `GET /rest/basket/8` avec le jeton de A retourne `200` et le panier du compte B (id 28) ; `GET /api/BasketItems/10` retourne également l'article de B. L'identifiant est séquentiel et aucun contrôle de propriété n'est effectué.
- **F05.2 — BFLA sur l'annuaire** : `GET /api/Users/` avec le jeton de A retourne `200` et la liste des 29 comptes (e-mails, rôles, dernière IP, état du compte). `GET /api/Users/28` retourne la fiche de B. L'endpoint devrait être réservé aux administrateurs.

La preuve `R2_10` a été produite avec une session neuve, sans cookie résiduel : le jeton `Authorization` décodé contient notamment `id: 27` et `role: customer`. Le statut `200` sur `/api/Users/` ne peut donc pas être attribué à un jeton administrateur.

**Nuance sur les preuves T05.** Les fichiers T05 contiennent un cookie administrateur résiduel en plus de l'en-tête `Authorization` du client A. Ils ne suffisent donc pas, à eux seuls, à démontrer la lecture BOLA ; le rejeu GUI avec deux profils distincts doit lever cette ambiguïté. En revanche, le BFLA sur `/api/Users` est confirmé sans ambiguïté par `R2_10` (session neuve, aucun cookie), et l'écriture BOLA sur l'item 10 du panier 8 est confirmée par `R2_08` (jeton client A, aucun cookie).

## Étapes de reproduction

1. Créer deux comptes clients A et B via `POST /api/Users`, puis s'authentifier avec A.
2. `GET /rest/basket/<id-panier-B>` avec le jeton de A → `200` et contenu du panier de B.
3. `GET /api/BasketItems/<id-item-B>` avec le jeton de A → `200`.
4. `GET /api/Users/` avec le jeton de A → `200` et liste des comptes.
5. `GET /api/Users/<id-B>` avec le jeton de A → `200` et fiche de B.

## Impact

Divulgation de données personnelles et commerciales : contenu des paniers, habitudes d'achat, e-mails, rôles et dernière adresse IP de l'ensemble des utilisateurs. Cette énumération facilite le ciblage (phishing, bourrage d'identifiants) et constitue une atteinte à la vie privée. Le score CVSS reflète la confidentialité élevée de l'annuaire ; le sous-constat panier seul serait coté 4.3.

## Remédiation

- Vérifier côté serveur, pour chaque ressource identifiée, que l'utilisateur authentifié en est le propriétaire ou dispose d'un rôle explicitement autorisé (middleware d'autorisation objet).
- Réserver `/api/Users` et `/api/Users/:id` aux administrateurs ; filtrer les champs retournés (e-mail, dernière IP) selon le rôle.
- Appliquer le même contrôle à `PUT/DELETE /api/BasketItems/:id` (voir F06).
- Ajouter des tests d'autorisation automatisés avec deux comptes (A ne doit jamais accéder aux objets de B) dans la CI.

---

*Preuves à compléter par des captures Burp/Caido avec deux sessions de navigateur distinctes, sans cookie résiduel, pour lever toute ambiguïté sur le jeton utilisé.*
