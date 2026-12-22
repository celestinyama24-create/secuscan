# SecuScan

Analyseur statique de sécurité (SAST) pour les applications web **Python / Django / Flask**.
Il lit votre code source sans l'exécuter et signale les failles courantes de l'OWASP Top 10, avec sévérité, ligne et correctif recommandé.

## Ce que SecuScan détecte

| Règle | Sévérité | Faille |
|---|---|---|
| `SQLI-001/002/003` | Critique / Moyenne | Injection SQL (f-string, concaténation, variable dans une requête) |
| `SEC-001` | Critique | Secret codé en dur (mot de passe, clé API, token) |
| `CMD-001/002` | Critique / Haute | Injection de commandes (`os.system`, `shell=True`) |
| `XSS-001/002/010` | Haute / Moyenne | XSS (`mark_safe`, `render_template_string`, filtre `|safe`) |
| `DESER-001/002` | Haute | Désérialisation non sûre (`yaml.load`, `pickle.loads`) |
| `TLS-001` | Haute | Vérification TLS désactivée (`verify=False`) |
| `CFG-001` | Haute | `debug=True` en production |
| `EVAL-001/002` | Haute | `eval()` / `exec()` sur des données non contrôlées |

## Installation

```bash
pip install -e .
```

## Utilisation

```bash
# Analyser un projet entier
secuscan ./mon-projet

# Sortie JSON (pour intégration CI)
secuscan ./mon-projet --json

# Faire échouer la commande dès une faille de sévérité « moyenne »
secuscan ./mon-projet --fail-on moyenne

# Démonstration sur l'application vulnérable fournie
secuscan ./examples
```

Codes de sortie : `0` = aucun constat au-dessus du seuil, `1` = constats détectés (pratique pour bloquer une pipeline CI/CD).

## Exemple de sortie

```
[CRITIQUE ] examples/vulnerable_app.py:10  SEC-001
           Secret codé en dur dans la variable « SECRET_KEY ».
           Correctif : Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).

[CRITIQUE ] examples/vulnerable_app.py:19  SQLI-002
           Requête SQL construite par concaténation : injection SQL possible.
           Correctif : Utiliser des requêtes paramétrées au lieu de concaténer la valeur.

Total : 8 constat(s) — 2 critique, 6 haute
```

## Limites connues (honnêteté oblige)

- Analyse mono-fichier basée sur des motifs : SecuScan ne fait pas de suivi de flux de données complet (taint analysis) comme Semgrep ou CodeQL.
- Les règles de sévérité « moyenne » sont volontairement prudentes : le tri humain fait partie de l'analyse.
- Les dépendances ne sont pas analysées : utiliser `pip-audit` en complément.

## Intégration CI/CD

```yaml
- name: Sécurité du code
  run: |
    pip install -e .
    secuscan . --fail-on haute
```

## Tests

```bash
pip install pytest
pytest
```

## Licence

MIT
