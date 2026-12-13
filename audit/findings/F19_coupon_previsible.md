# F19 — Code de réduction prévisible accepté

**Risque** : Obtention de réductions non autorisées par prédiction du code de coupon — **hypothèse non validée**  
**CWE** : CWE-340 (Prévisibilité d'un numéro de sécurité) / CWE-639  
**Référentiels** : OWASP Top 10 2025 — A06 Insecure Design ; OWASP API Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows ; ASVS 5.0 — V2.3 Business Logic Security, V11.5 Random Values ; WSTG 4.2 — WSTG-BUSL-01  
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N — **4.3 (Moyen — hypothèse)**  
**Statut** : **CONFIRMÉ** — le code dérivé `l}6D#hz3Tq` est accepté et renvoie une remise de 10 ; un code voisin invalide sert de contrôle négatif.
**Preuves** : `captures/capture_F19_candidate_coupon_200_discount10_A_MASQUER.png`, `captures/capture_F19_coupon_in_basket_A_MASQUER.png`, `captures/capture_F19_invalid_coupon_404_A_MASQUER.png` ; anciennes preuves brutes dans `audit/evidence/`.

## Constat

L'endpoint `PUT /rest/basket/:id/coupon/<code>` accepte le code dérivé de `DEC26-10` (`l}6D#hz3Tq`, transmis URL-encodé en `l%7D6D%23hz3Tq`) et retourne `200` avec `discount: 10`. Le GET du panier confirme que le coupon est enregistré. Un code voisin modifié est rejeté en `404 Invalid coupon`. Les anciens tests avaient utilisé un encodage erroné :
- `R2_03` : `PUT /rest/basket/7/coupon/l$G%3C-hz3Tq` → `404 Invalid coupon` ;
- `R3_03` : le champ `coupon` du panier reste `null` ;
- `T12_coupon_obsolete` : `WMNSDY2019` → `404`, comportement attendu.

L'acceptation du code dérivé confirme l'impact fonctionnel de la prédictibilité dans l'environnement de test. Documenter dans le rapport comment le motif `DEC26-10` a été obtenu. La preuve établit une remise de 10 %, pas un achat final ni un préjudice financier réalisé.

## Étapes de reproduction

1. Utiliser l'encodage Z85 de référence : `DEC26-10` → `l}6D#hz3Tq` (12 mois × quelques pourcentages forment un espace très réduit).
2. Encoder URL correctement les caractères spéciaux (`}`, `#`) : `l%7D6D%23hz3Tq`.
3. `PUT /rest/basket/<id>/coupon/l%7D6D%23hz3Tq` → vérifier `200` et `discount: 10`.
4. Relire le panier pour vérifier le champ `coupon`.
5. Envoyer le code voisin témoin ; constater `404 Invalid coupon`.

## Impact

- **Démontré** : application d'une remise de 10 % via le code dérivé accepté.
- **Non démontré** : commande finale avec remise ou perte financière effective.

## Remédiation

- Générer les codes de coupon de manière aléatoire (CSPRNG) avec un espace suffisamment large.
- Stocker côté serveur la validité, l'usage unique et l'éligibilité ; ne pas déduire le code d'un motif temporel.
- Re-tester avant de qualifier le constat.

---

*La prédictibilité est confirmée par l'acceptation du code dérivé ; décrire précisément la source de la règle de génération dans le rapport.*
