# État du dossier et dernières étapes

**Projet** : audit d’OWASP Juice Shop v20.5.0 et crAPI avec Caido et Burp Suite  
**Version documentaire** : 1.3 — 13 décembre 2026
**Auteurs** : Chafiq Boulghallat et KPADENOU Kossi Roland

## État actuel

- **Juice Shop** : 16 constats confirmés, 3 partiels (F02, F10, F11), et F20 conservé comme contrôle négatif. F18 repose aussi sur la confirmation de l’auditeur que le panier était vide avant le checkout; cette précondition n’apparaît pas dans la capture.
- **crAPI** : CAPI-01 documente l’accès du compte A à la localisation du véhicule de B, avec `200` pour le même identifiant sous les deux comptes. Ce statut s’appuie sur l’association A/B déclarée par l’auditeur; les captures publiques ont les jetons et données personnelles masqués. Le test JWT est un contrôle négatif. Le changement de numéro est partiel; mass assignment, rate limiting et SSRF ne sont pas testés.
- **Identité** : les documents nomment les auteurs « Chafiq Boulghallat et KPADENOU Kossi Roland ». Le rapport PDF source antérieur contenant l’ordre erroné a été remplacé par le PDF généré depuis la source Markdown.
- **Secrets** : les preuves HTTP texte ont été nettoyées des JWT et cookies de session. Les captures originales contenant jetons ou données personnelles restent des fichiers de travail locaux et ne doivent pas être poussées. Une clé GitHub `ghp_…` a été publiée dans la conversation : la révoquer et en créer une nouvelle avant toute authentification GitHub.

## Livrables de référence

| Livrable | Source canonique |
|---|---|
| Rapport final | `rapport/rapport_audit.tex` et `rapport/rapport_audit.pdf` |
| Notes et inventaire détaillé | `rapport/rapport_audit.md` |
| Dossier théorique | `theorique/dossier_theorique.md` et son PDF généré |
| Soutenance | `soutenance/support_soutenance.tex` et `soutenance/support_soutenance.pdf` |
| Constats Juice Shop | `audit/findings/F01_…` à `F20_…`, `audit/findings/index.md` |
| Constats crAPI | `audit/crapi/findings/CAPI-01_BOLA_localisation_vehicule.md` |
| Journaux | `audit/journal_tests.md`, `audit/crapi/journal_crapi.md` |
| Preuves textuelles | `audit/evidence/` — valeurs de session remplacées par des marqueurs |
| Captures publiables | `captures/README.md` et les JPEG expurgés listés dans ce fichier |
| Reproduction | `audit/scripts/run_audit.py`, `run2.py`, `run3.py`, `audit_lib.py` |

## À terminer avant la remise finale

1. Vérifier hors des captures que les comptes A et B de CAPI-01 sont distincts et que le véhicule testé appartient à B. La fiche le signale comme condition de diffusion.
2. Signer `templates/autorisation_test.md` si la consigne pédagogique l’exige et ajouter l’outil/version exacts dans les journaux.
3. Vérifier les livrables PDF LaTeX. Pour les recompiler : deux passes de `pdflatex` sur `rapport/rapport_audit.tex`, puis une passe sur `soutenance/support_soutenance.tex`.
4. Examiner les captures publiables, vérifier qu’aucun jeton, e-mail ou renseignement de localisation ne reste lisible. Les fichiers PNG bruts sont exclus du dépôt par `.gitignore`.
5. Révoquer la clé GitHub publiée dans la conversation. Authentifier Git via Git Credential Manager avec une nouvelle clé ; ne pas la coller dans une commande, URL, fichier ou message.
6. Après authentification, créer un commit de publication propre et pousser la version assainie vers `origin`. Le remplacement de l’historique distant n’a pas encore été effectué.

## Ne pas présenter comme réalisés

- F02 : les erreurs SQL sont observées, mais l’extraction UNION n’est pas établie dans la session GUI récente.
- F10 : le rejeu actuel retourne `410` sans contenu XML; conserver le résultat antérieur séparément et ne pas le présenter comme reproduit dans le conteneur courant.
- F11 : aucun callback SSRF n’a été observé.
- crAPI API-C-04 mass assignment, API-C-05 rate limiting et API-C-06 SSRF : non testés.
- Re-test après remédiation : non réalisé.

