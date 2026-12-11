# Captures GUI — à produire

Ce dossier est réservé aux captures d'écran authentiques de Burp Suite et de Caido.

**Aucune capture n'est fournie dans le package** : l'auditeur doit les produire lui-même en suivant `walkthrough/burp_caido_walkthrough.md`. Les preuves HTTP brutes de `audit/evidence/` ne remplacent pas une capture GUI et ne doivent pas être présentées comme telles.

## Nomenclature attendue

```text
capture_F01_login_sqli.png
capture_F03_jwt_none.png
capture_F05_bola_bfa.png
capture_F06_bola_ecriture.png
capture_F10_xxe.png
capture_F12_reset_jim.png
...
```

## Règles

- Capturer la requête **et** la réponse, avec le statut HTTP visible.
- Masquer les cookies et jetons sensibles s'ils ne sont pas nécessaires à la démonstration.
- Ne jamais retoucher une capture pour simuler un résultat.
- Consigner la date, l'outil (Burp/Caido) et le constat associé dans le journal de test.
