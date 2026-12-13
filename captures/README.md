# Captures publiables

Ce dossier de dépôt ne contient que les copies expurgées listées ci-dessous. Les originaux PNG Burp/Caido restent dans l’espace de travail et sont exclus du dépôt par `.gitignore`, car plusieurs contiennent des Bearer, cookies, OTP ou données personnelles. Ne jamais enlever cette exclusion sans anonymiser et vérifier chaque capture.

| Fichier | Preuve | Données masquées |
|---|---|---|
| `capture_F01_login_sqli_redacted.jpg` | Juice Shop F01 — requête et réponse `200` | JWT et adresse du compte |
| `capture_F18_negative_quantity_ui.jpg` | Juice Shop F18 — panier affichant la quantité `-5` | Aucune donnée de compte visible |
| `capture_F20_TRACE_caido_clean_redacted.jpg` | Juice Shop F20 — TRACE `200`, marqueur non reflété | Marqueur et adresse de test |
| `capture_crapi_vehicle_location_B_witness_redacted.jpg` | crAPI CAPI-01 — B consulte son véhicule (`200`) | Bearer, coordonnées, nom, e-mail |
| `capture_crapi_vehicle_location_A_reads_B_redacted.jpg` | crAPI CAPI-01 — A consulte le même véhicule (`200`) | Bearer, coordonnées, nom, e-mail |

Les autres requêtes/réponses sont documentées dans `audit/evidence/` et les journaux. Les captures privées peuvent être conservées pour les travaux, mais ne doivent pas être copiées dans une version publique avant expurgation vérifiée.
