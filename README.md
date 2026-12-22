# SecuScan

Analyseur statique de sécurité (SAST) pour les applications web **Python / Django / Flask**.
Il lit votre code source sans l'exécuter et signale les failles courantes, avec sévérité, ligne et correctif recommandé.

## Ce que SecuScan détecte

| Règle | Sévérité | Faille |
|---|---|---|
| `SQLI-001/002` | Critique | Injection SQL (f-string, concaténation, variable dans une requête) |
| `SEC-001` | Critique | Secret codé en dur (mot de passe, clé API, token) |
| `CMD-001/002` | Critique / Haute | Injection de commandes (`os.system`, `shell=True`) |
| `XSS-001/002/010` | Haute / Moyenne | XSS (`mark_safe`, `render_template_string`, filtre `|safe`) |
| `DESER-001/002` | Haute | Désérialisation non sûre (`yaml.load`, `pickle.loads`) |
| `TLS-001` | Haute | Vérification TLS désactivée (`verify=False`) |
| `CFG-001` | Haute | `debug=True` en production |
| `EVAL-001/002` | Haute | `eval()` / `exec()` |
| `DEP-001` | Haute | Dépendance Python avec vulnérabilité connue (via pip-audit) |

## Installation

Installation de base :

```bash
pip install -e .
```

Pour activer l'audit des dépendances :

```bash
pip install -e ".[security]"
```

Pour activer l'export des rapports PDF :

```bash
pip install -e ".[pdf]"
```

## Utilisation

# Générer un rapport JSON structuré
secuscan ./mon-projet --json

# Générer un rapport PDF
secuscan ./mon-projet --pdf rapport.pdf

# Générer simultanément les rapports JSON et PDF
secuscan ./mon-projet --json --pdf rapport.pdf

```bash
# Analyser le code source
secuscan ./mon-projet

# Analyser le code et les dépendances déclarées dans requirements*.txt
secuscan ./mon-projet --dependencies

# Sortie JSON pour intégration CI
secuscan ./mon-projet --dependencies --json

# Faire échouer la commande dès une faille de sévérité moyenne
secuscan ./mon-projet --dependencies --fail-on moyenne
```

SecuScan recherche récursivement les fichiers `requirements*.txt` et les audite avec `pip-audit`.
L'audit interroge les bases publiques de vulnérabilités et nécessite une connexion Internet.
Les dépendances du projet analysé ne sont pas installées ni exécutées par SecuScan.


L'option `--pdf rapport.pdf` exporte le même rapport structuré dans un document PDF paginé, avec synthèse, répartition par sévérité et détail des constats. L'option `--json` peut être combinée avec `--pdf` pour produire les deux formats au cours du même scan.

La sortie `--json` produit un rapport versionné contenant la cible, la date UTC de génération, le nombre total de constats, leur répartition par sévérité, le niveau de risque le plus élevé observé et le détail des constats avec leurs correctifs. Le niveau de risque reprend la sévérité la plus élevée trouvée ; SecuScan ne calcule pas de score numérique arbitraire.

Codes de sortie : `0` = aucun constat au-dessus du seuil, `1` = constats détectés, `2` = erreur d'audit.

## Historique des analyses

Chaque analyse est automatiquement enregistrée au format JSON dans `~/.secuscan/history` (dans le profil de l'utilisateur). Les rapports restent sur la machine et ne sont pas envoyés à un service externe.

```bash
# Afficher les analyses enregistrées
secuscan --history

# Afficher le rapport JSON d'une analyse précise
secuscan --show-history IDENTIFIANT

# Choisir un autre répertoire pour l'historique
secuscan ./mon-projet --history-dir ./mes-rapports

# Désactiver l'enregistrement pour une analyse
secuscan ./mon-projet --no-history
```

L'identifiant de chaque analyse est affiché après le scan. L'historique conserve le rapport structuré, la cible, la date, le niveau de risque et les constats. Les fichiers JSON peuvent être archivés ou exploités par d'autres outils.

## Limites connues

- L'analyse du code repose sur des règles statiques ; elle ne réalise pas encore une analyse complète des flux de données (taint analysis).
- Les fichiers pris en charge pour l'audit des dépendances sont actuellement les `requirements*.txt`. Les formats Poetry et Pipenv ne sont pas encore pris en charge.
- La sévérité DEP-001 est fixée à « haute » car le format JSON standard de pip-audit ne fournit pas toujours une sévérité CVSS exploitable. L'identifiant de vulnérabilité et les versions corrigées sont affichés lorsqu'ils sont disponibles.
- Les constats doivent être vérifiés par un humain avant toute décision de mise en production.

## Tests

```bash
pip install pytest
pytest
```

## Licence

MIT
