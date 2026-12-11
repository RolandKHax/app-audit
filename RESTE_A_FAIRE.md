# Ce qui reste à faire

**Projet** : Audit OWASP Juice Shop v20.5.0 avec Caido et Burp Suite — Sujet I.1  
**État du package** : version 1.1 du 10 décembre 2026  
**Décompte** : 16 constats confirmés / 2 partiels (F02, F11) / 1 hypothèse (F19) / 1 contrôle négatif (F20)

---

## 1. Ce qui est déjà terminé

| Élément | Fichier | État |
|---|---|---|
| Rapport d'audit complet | `rapport/rapport_audit.md` | ✅ Rédigé (27 p. PDF) |
| Dossier théorique | `theorique/dossier_theorique.md` | ✅ Rédigé (29 p. PDF) |
| Support de soutenance | `soutenance/support_soutenance.md` | ✅ Rédigé (18 diapos + notes, 10 p. PDF) |
| Fiches de constat F01–F20 | `audit/findings/` | ✅ Corrigées et cohérentes |
| Index des constats | `audit/findings/index.md` | ✅ Décompte 16/2/1 |
| Journal de test | `audit/journal_tests.md` | ✅ 60 résultats + preuves R2/R3 |
| Grille de conformité | `audit/grille_conformite.csv/.md` | ✅ Régénérée |
| Plan de remédiation | `audit/plan_remediation.csv/.md` | ✅ P1/P2/P3 + section à confirmer |
| Lab reproductible | `lab/docker-compose.yml`, `lab/README.md` | ✅ Prêt (Docker à démarrer) |
| Walkthrough GUI | `walkthrough/burp_caido_walkthrough.md` | ✅ Corrigé |
| Preuves brutes | `audit/evidence/` | ✅ 73 fichiers |
| Scripts | `audit/scripts/` | ✅ Fonctionnels (chemins relatifs) |

---

## 2. Actions bloquantes pour un rendu « professionnel »

### 2.1 Produire les captures Burp/Caido authentiques

**Pourquoi** : le sujet porte explicitement sur Caido et Burp Suite. Les preuves actuelles sont des fichiers HTTP bruts produits par Python ; elles sont valides et reproductibles, mais le jury attend des captures d'écran des outils.

**Comment** :

1. Démarrer Docker Desktop, puis :
   ```bash
   cd lab
   docker compose up -d
   curl -I http://127.0.0.1:3000/
   ```
2. Installer Burp Suite Community (ou Caido) et configurer le proxy sur `127.0.0.1:8080`.
3. Suivre `walkthrough/burp_caido_walkthrough.md`, section 3, test par test.
4. Enregistrer les captures dans `captures/` avec la nomenclature :
   - `capture_F01_login_sqli.png`
   - `capture_F03_jwt_none.png`
   - `capture_F05_bola_bfa.png`
   - `capture_F06_bola_ecriture.png`
   - `capture_F10_xxe.png`
   - `capture_F12_reset_jim.png`
   - etc.
5. Insérer les captures dans `rapport/rapport_audit.md` (section 5) et dans `soutenance/support_soutenance.md` (emplacements `[CAPTURE ...]`).

**Durée estimée** : 2–4 heures.

### 2.2 Compléter et signer l'autorisation de test

**Fichier** : `templates/autorisation_test.md`

Remplacer les champs `[Nom]`, `[Établissement]`, `[dates]`, puis faire signer par l'encadrant. Sans autorisation signée, un audit n'est pas défendable — même sur un lab local.

**Durée** : 15 minutes.

### 2.3 Finaliser les trois constats non confirmés

#### F02 — SQLi sur la recherche (partiel)

**Ce qui manque** : une extraction UNION réussie.

**À faire dans Burp Repeater** :

1. Déterminer le nombre de colonnes du `SELECT` de `/rest/products/search` :
   ```
   q=apple' ORDER BY 1-- 
   q=apple' ORDER BY 2--
   ...
   ```
   Le premier `ORDER BY` qui renvoie `500` indique le nombre de colonnes + 1.
2. Construire une charge UNION compatible :
   ```
   q=apple')) UNION SELECT id,email,password,role,deluxeToken,lastLoginIp,profileImage,totpSecret,isActive FROM Users--
   ```
   Ajuster les parenthèses et le nombre de colonnes jusqu'à obtenir `200` avec des lignes `Users`.
3. Si une ligne `Users` apparaît : F02 devient **confirmée** ; mettre à jour la fiche, l'index, le journal, le rapport et le plan.
4. Si l'extraction échoue : conserver **partiel** et reclasser F02 en « erreurs SQL non exploitées » (score à revoir à la baisse).

**Preuve attendue** : capture Repeater avec la réponse contenant `admin@juice-sh.op` (ou un hash).

#### F11 — SSRF (partiel)

**Ce qui manque** : un callback observé.

**À faire** :

1. Lancer un listener :
   ```bash
   python3 -m http.server 4444 --bind 127.0.0.1
   ```
2. Avec un jeton valide, envoyer :
   ```
   POST /profile/image/url
   {"imageUrl":"http://127.0.0.1:4444/ssrf-test.jpg"}
   ```
3. Vérifier que le listener reçoit une requête `GET /ssrf-test.jpg`.
4. Si aucun callback : tester avec Burp Collaborator (Professional) ou un service OAST public, ou vérifier les logs du conteneur :
   ```bash
   docker logs <conteneur> 2>&1 | grep ssrf-test
   ```
5. Si callback : F11 devient **confirmée** ; sinon, conserver **partiel**.

**Preuve attendue** : capture du listener + requête + réponse.

#### F19 — Coupon prévisible (hypothèse)

**Ce qui manque** : un test avec le bon code.

**Encodage correct** : `DEC26-10` → **`l}6D#hz3Tq`** (Z85), URL-encodé : `l%7D6D%23hz3Tq`.

**À faire** :

1. Créer un panier neuf avec un compte de test.
2. Envoyer :
   ```
   PUT /rest/basket/<id>/coupon/l%7D6D%23hz3Tq
   ```
3. Vérifier `200` et `discount: 10` dans la réponse.
4. Tester un code aléatoire (`l%7D6D%23hz3Tr`) comme témoin négatif.
5. Si `200` : F19 devient **confirmée** ; sinon, l'hypothèse est **rejetée** et F19 reste non confirmée (ou est retirée du décompte).

**Preuve attendue** : capture Repeater avec la réponse `200` et le champ `discount`.

**Durée estimée** : 1–2 heures pour les trois.

---

## 3. Actions importantes mais non bloquantes

### 3.1 Construire la matrice d'autorisation A/B

**Objectif** : rendre F05/F06 incontestables.

**Méthode** :

1. Deux profils de navigateur distincts (ou deux conteneurs) : compte A et compte B.
2. Pour chaque endpoint, noter le statut HTTP observé avec le jeton de A :

| Endpoint | A (son objet) | A → objet B | Admin |
|---|---|---|---|
| `GET /rest/basket/<id>` | 200 | 200 (F05) | 200 |
| `GET /api/BasketItems/<id>` | 200 | 200 (F05) | 200 |
| `PUT /api/BasketItems/<id>` | 200 | 200 (F06) | 200 |
| `GET /api/Users/` | 200 (F05 BFLA) | — | 200 |
| `GET /api/Users/<id-B>` | 200 | 200 (F05) | 200 |

3. Insérer la matrice dans le rapport (section 4.3 ou annexe).

**Durée** : 1 heure.

### 3.2 Re-test après remédiation (facultatif mais valorisé)

Le plan de remédiation définit les critères de vérification. Si vous avez le temps :

1. Appliquer une correction (par exemple F01 : requêtes paramétrées).
2. Rejouer la requête d'attaque.
3. Vérifier `401` et l'absence de jeton admin.
4. Documenter le re-test dans le journal.

**Durée** : variable selon les corrections.

### 3.3 Compléter les tests client-side

Le contrôle négatif F20 ne couvre que les commentaires. Les autres surfaces (profil, panier, recherche) n'ont pas été testées au navigateur. Un test XSS manuel avec Burp ou un navigateur dédié permettrait de compléter la couverture.

**Durée** : 1–2 heures.

---

## 4. Mise en forme finale

### 4.1 Régénérer les PDF (déjà fait)

Les versions PDF sont générées par `audit/scripts/build_docs.py` (WeasyPrint). Le script utilise des chemins relatifs et produit les tableaux larges (journal, index, grille, plan) en **A4 paysage**. Le HTML intermédiaire n'est pas conservé.

```bash
cd projet_audit
python3 -m pip install markdown weasyprint   # une seule fois
python3 audit/scripts/build_docs.py
```

La commande régénère tous les `.pdf` à côté des sources Markdown. Elle doit être relancée après toute modification d'un livrable.

### 4.2 Support de soutenance

- Le PDF « handout » (18 diapositives + notes) est déjà généré : `soutenance/support_soutenance.pdf`.
- Un PPTX reste optionnel : Marp, Slidev ou recopie manuelle dans PowerPoint/Google Slides.
- Insérer les captures GUI aux emplacements `[CAPTURE ...]` après la session Burp/Caido.

### 4.3 Relire et harmoniser

Check-list (revue du 10 décembre 2026) :

- [x] Vérifier le décompte 16/2/1 dans tous les documents.
- [x] Vérifier que F02, F11, F19 sont bien marqués partiels/non confirmés partout.
- [x] Vérifier les scores CVSS (F05 = 6.5, F07–F10 = 6.5, F18 = 4.3).
- [x] Vérifier l'absence de chemins utilisateur codés en dur dans les livrables.
- [ ] Vérifier que les captures sont bien référencées (après la session GUI).
- [ ] Vérifier les noms et dates (auditeur, établissement, encadrant).

### 4.4 Repackager le dossier

Le zip actuel est un snapshot. Créer un zip propre :

```bash
cd "/chemin/vers/le/dossier/parent"
zip -r projet_audit_final.zip projet_audit \
  -x "*/node_modules/*" -x "*/.git/*" -x "*/__pycache__/*"
```

---

## 5. Préparation de la soutenance

### 5.1 Chronométrer

Le support prévoit 12 minutes + 3 minutes de démo + 5 minutes de questions. Répéter au moins deux fois.

### 5.2 Choisir la démo

- **Option A (recommandée)** : F01 avec Burp Repeater. Simple, rapide, spectaculaire.
- **Option B** : F05 avec deux sessions A/B. Plus subtile, montre la maîtrise du contrôle d'accès.
- **Option C (repli)** : montrer les preuves brutes si le lab ne démarre pas.

### 5.3 Préparer les questions

Le support contient 8 questions probables avec des réponses courtes. Les plus importantes :

- « Pourquoi 16 et pas 19 ? » → F02/F11 partiels, F19 hypothèse.
- « Pourquoi F05 à 6.5 ? » → confidentialité élevée de l'annuaire (`C:H`).
- « Burp ou Caido ? » → complémentarité, pas opposition.
- « Avez-vous testé crAPI ? » → non, limite assumée, perspective.

### 5.4 Vérifier la logistique

- [ ] Lab démarré et testé la veille.
- [ ] Captures intégrées et lisibles.
- [ ] PDF de secours sur clé USB.
- [ ] Autorisation signée imprimée.
- [ ] Rapport imprimé ou accessible.
- [ ] Chronomètre.

---

## 6. Ordre recommandé

| Priorité | Action | Durée | Bloquant ? |
|---|---|---|---|
| 1 | Démarrer le lab et tester les scripts | 30 min | Oui |
| 2 | Produire les captures F01, F03, F05, F06, F10, F12 | 2–4 h | Oui |
| 3 | Finaliser F02, F11, F19 | 1–2 h | Non (mais valorisé) |
| 4 | Construire la matrice A/B | 1 h | Non |
| 5 | Compléter et signer l'autorisation | 15 min | Oui |
| 6 | Insérer les captures dans le rapport et le support | 1 h | Oui |
| 7 | Régénérer les PDF (`audit/scripts/build_docs.py`) | 5 min | Non (déjà fait) |
| 8 | Répéter la soutenance | 1 h | Oui |
| 9 | Repackager le dossier | 15 min | Oui |

---

## 7. Points de vigilance

- **Ne jamais fabriquer de capture.** Si un test ne passe pas, documenter l'échec et conserver le statut partiel.
- **Ne pas exposer le lab** sur le réseau : `127.0.0.1` uniquement.
- **Vérifier les sessions** : deux profils distincts pour A/B, sinon les cookies résiduels faussent les résultats.
- **Ne pas confondre** preuve HTTP brute et capture GUI : les deux sont complémentaires, pas interchangeables.
- **Mettre à jour tous les documents** si un constat change de statut (fiche, index, journal, rapport, plan, support).
- **Sauvegarder** avant modification : `git` ou copie datée.

---

## 8. En cas de problème

| Problème | Solution |
|---|---|
| Docker ne démarre pas | Vérifier Docker Desktop, `docker info`, redémarrer le service |
| Port 3000 occupé | `lsof -i :3000`, changer le port dans `docker-compose.yml` |
| Juice Shop ne répond pas | `docker logs <conteneur>`, attendre 30 s, vérifier `curl` |
| Burp ne capture pas | Vérifier le proxy Firefox, le certificat CA, l'état d'Intercept |
| F02 UNION échoue | Ajuster le nombre de colonnes et les parenthèses ; documenter l'échec |
| F11 pas de callback | Vérifier le listener, tester une URL externe, consulter les logs |
| F19 code refusé | Vérifier l'encodage URL (`%7D`, `%23`), tester sur un panier neuf |

---

*Feuille de route établie le 10 décembre 2026. Mettre à jour au fur et à mesure de l'avancement.*
