# CloudTrail Sentinel AI

![Cartographie du projet](docs/cartographie.png)


Système de détection d'anomalies sur des journaux **AWS CloudTrail fictifs**,
centré sur les activités **IAM**. Aucun compte AWS n'est nécessaire : le
corpus est un laboratoire annoté, généré de façon reproductible au format
officiel des enregistrements CloudTrail.

- **Entrée** : événements CloudTrail JSON (`{"Records": [...]}`)
- **Sortie** : chronologie, anomalie par utilisateur, score de risque,
  indices d'investigation (justification de chaque alerte)

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Lancement

```bash
# 1. Générer le corpus annoté + fichiers de démo (seed 42, reproductible)
python scripts/generate_data.py

# 2. Entraîner Isolation Forest + Random Forest et évaluer (results/evaluation.json)
python scripts/train_evaluate.py

# 3. API FastAPI (ingestion + scoring + alertes + chronologie)
uvicorn api.main:app --reload --port 8000
#    POST /ingest   {"Records": [...]}   -> résumé + alertes stockées
#    POST /score    {"Records": [...]}   -> chronologie + alertes, sans stockage
#    GET  /alerts   GET /timeline   GET /health   (doc interactive : /docs)

# 4. Dashboard Streamlit (chronologie, alertes, justification, démo)
streamlit run dashboard/app.py

# 5. Tests
python -m pytest tests -q
```

Exemple d'ingestion de la démo de soutenance :

```bash
curl -X POST localhost:8000/ingest -H 'Content-Type: application/json' \
     -d @data/demo_changement_privileges.json
curl localhost:8000/alerts
```

## Architecture

```
Corpus CloudTrail fictif annoté (5 personas, 3 scénarios)
        │  JSON {"Records": [...]}
        ▼
Validation Pydantic ──► Normalisation ──► Agrégation identité × fenêtre 15 min
                                              │
                          ┌───────────────────┴───────────────────┐
                          ▼                                       ▼
                 Règles heuristiques                 Isolation Forest + Random Forest
                 (risque connu, explicable)          (comportement inhabituel)
                          └───────────────────┬───────────────────┘
                                              ▼
                              Fusion hybride apprise (stacking logistique)
                              (plancher 85 si règle grave, cold start = règles)
                                              ▼
                        API FastAPI + Dashboard Streamlit
                        chronologie · alertes · justification
```

| Module | Rôle |
|---|---|
| `src/cloudtrail_sentinel/models.py` | Schéma Pydantic des enregistrements CloudTrail, validation JSON |
| `src/cloudtrail_sentinel/generator.py` | Corpus annoté reproductible : personas, scénarios, démo |
| `src/cloudtrail_sentinel/features.py` | Profil d'habitudes + agrégation identité × fenêtre glissante 15 min |
| `src/cloudtrail_sentinel/rules.py` | Baseline : règles heuristiques explicables |
| `src/cloudtrail_sentinel/ml.py` | Isolation Forest (normal uniquement) + Random Forest (labels) |
| `src/cloudtrail_sentinel/fusion.py` | Stacking logistique appris sur validation, plancher critique, sévérités, indices |
| `src/cloudtrail_sentinel/evaluation.py` | Seuils sur validation, recall par scénario, faux positifs, délai |
| `src/cloudtrail_sentinel/pipeline.py` | Orchestration entraînement / scoring / alertes / chronologie |
| `api/main.py` | API FastAPI : `/health`, `/ingest`, `/score`, `/alerts`, `/timeline` |
| `dashboard/app.py` | Dashboard Streamlit : import démo, chronologie, alertes justifiées |

## Données : personas et scénarios

**5 personas normaux** aux habitudes distinctes (horaires, IP, actions) :
développeur, administratrice, pipeline CI/CD, auditeur lecture seule,
compte de sauvegarde nocturne. Le bruit bénin est inclus : IP de VPN,
sessions d'audit en rafale, onboarding d'employé par l'administratrice —
ces cas ressemblent partiellement aux attaques et créent de vrais faux
positifs à gérer.

**3 scénarios suspects** (variantes d'identité, d'heure, d'IP et d'ordre) :

1. **Escalade de privilèges** : activité normale → `AttachUserPolicy`
   AdministratorAccess sur soi-même (ou policy wildcard / IAMFullAccess)
   → `CreateAccessKey`. C'est le scénario de la démonstration.
2. **Persistance / backdoor** : `CreateUser` → `CreateLoginProfile` →
   policy à droits élevés → `CreateAccessKey` depuis une IP nouvelle.
3. **Reconnaissance + évasion** : rafale `List*`/`Get*` IAM avec de
   nombreux `AccessDenied` → `StopLogging` / `DeleteTrail`.

**Anti-fuite** : labels par construction du scénario, jamais produits par
les règles (sinon l'évaluation serait circulaire) ; annotations dans des
fichiers séparés des événements ; train / validation / test sur des
périodes disjointes, instances jamais partagées ; scénario de démo séparé,
avec identité et IP jamais vues à l'entraînement.

## Évaluation — résultats réellement mesurés (seed 42)

Commande : `python scripts/train_evaluate.py` → `results/evaluation.json`.
Corpus : train 5 216 événements, validation 1 553 (286 suspects), test
2 041 dont 376 suspects (18,4 % : corpus de laboratoire **enrichi**, la
précision ne se transpose pas telle quelle en production).

### Pourquoi la première fusion perdait, et ce qui l'a remplacée

Diagnostic sur la validation : 37 % des événements suspects ont un score
règles de 0, et la médiane du score règles sur le scénario
reconnaissance/évasion est de 15, contre 81 pour le score IA. La moyenne
fixe 55 % règles + 45 % IA plafonnait donc ces événements vers 45-55,
sous le seuil d'alerte : elle diluait exactement le signal de l'IA
(F1 validation 0,725, 105 événements de reconnaissance manqués sur 113
faux négatifs).

Fusion retenue : **stacking par régression logistique apprise sur la
validation uniquement** (scores règles / Isolation Forest / Random Forest
+ indicateur de règle critique + indices observés : nouvelle IP, ratio
d'erreurs, erreurs et écritures IAM en 15 min). Le modèle apprend quand
faire confiance à chaque source au lieu d'imposer un poids fixe. Le seuil
hybride est choisi sur les prédictions **out-of-fold** de la validation
(validation croisée groupée par instance de scénario : les événements
d'une même attaque ne sont jamais répartis entre plis), avec le même
critère pour toutes les approches : précision événement ≥ 90 %, puis F1
maximal. Le test ne sert qu'à mesurer le résultat final. Le plancher
critique (85) et l'alerte garantie sur règle grave sont conservés.

**Cold start** : une identité absente du profil d'habitudes n'a pas
d'historique comportemental ; ses scores IA ne sont pas calibrés (une
nouvelle identité qui lit IAM paraît « anormale »). Le système retombe
alors sur les règles connues, plancher critique inclus, le temps
d'apprendre son profil. C'est le cas de l'identité de démonstration.

### Validation (sélection de la méthode et des seuils)

| Approche | Seuil | Précision | Recall évén. | F1 | Faux positifs |
|---|---|---|---|---|---|
| Règles seules | 37,5 | 0,949 | 0,392 | 0,555 | 4 |
| IA seule | 67,5 | 0,927 | 0,839 | 0,881 | 12 |
| Hybride ancienne fusion 55/45 | 47,5 | 0,906 | 0,605 | 0,725 | 10 |
| **Hybride stacking (out-of-fold)** | 87,5 | **0,950** | **0,871** | **0,909** | 11 |

### Test (mesure finale, seuils figés depuis la validation)

| Approche | Seuil | Précision | Recall évén. | F1 | Recall 3 scénarios | Faux positifs | Délai moyen |
|---|---|---|---|---|---|---|---|
| Règles seules | 37,5 | 0,988 | 0,439 | 0,608 | 1,00 / 1,00 / 1,00 | 2 | 2,92 min |
| IA seule | 67,5 | 0,937 | 0,864 | 0,899 | 1,00 / 1,00 / 1,00 | 18 | 0,69 min |
| Hybride ancienne fusion 55/45 | 47,5 | 0,932 | 0,652 | 0,767 | 1,00 / 1,00 / 1,00 | 13 | 1,47 min |
| **Hybride stacking** | 87,5 | **0,955** | **0,910** | **0,932** | 1,00 / 1,00 / 1,00 | 14 | **0,66 min** |

### Robustesse multi-seed

`python scripts/robustesse_seeds.py` → `results/robustesse.json` : même
protocole complet sur les seeds 42, 1, 7 et 123 (données régénérées,
tout réentraîné, seuils sur validation à chaque fois). F1 événement test,
moyenne ± écart-type : règles 0,580 ± 0,025 ; IA seule 0,887 ± 0,014 ;
ancienne fusion 0,777 ± 0,056 ; **hybride stacking 0,896 ± 0,027**
(précision 0,950 ± 0,011, recall 0,849 ± 0,050, 13,3 ± 3,3 faux
positifs). Le seed 42 est au-dessus de la moyenne : c'est la moyenne
multi-seed qui décrit honnêtement la méthode, pas le meilleur seed.

Lecture honnête de ces chiffres :

- Les quatre approches détectent **toutes les instances** des 3 scénarios
  (recall par scénario = 1,00) : au moins un événement de chaque séquence
  déclenche une alerte. Le recall *événement*, lui, sépare les approches.
- L'hybride stacking obtient le meilleur F1 et la meilleure précision
  des approches avec IA, avec moins de faux positifs que l'IA seule
  (14 contre 18 incidents dédupliqués) et le délai moyen le plus court.
  Il garde l'explicabilité des règles et le plancher critique.
- Les règles seules restent les plus précises (0,988, 2 faux positifs)
  mais manquent la majorité des événements suspects pris isolément,
  notamment le début des rafales de reconnaissance.
- Faux positifs concentrés sur `admin.sophie` et `auditor.readonly` :
  leurs activités légitimes (onboarding, audits en rafale) ressemblent
  aux scénarios. `backup.service`, très régulier, n'en produit aucun.
- Feature la plus importante du Random Forest : `new_ip` (0,18), suivie
  du taux d'erreurs et de l'écart depuis l'événement précédent. Attention :
  dans un vrai environnement, les IP changent plus souvent (VPN, DHCP) ;
  ce signal serait moins discriminant qu'en laboratoire.

### Conclusion défendable

« Les règles seules sont précises mais aveugles au début des attaques,
et l'IA seule détecte plus mais génère plus de fausses alertes. Notre
première fusion à poids fixes diluait le signal de l'IA, donc nous avons
appris la fusion sur la validation, sans jamais régler quoi que ce soit
sur le test. Résultat : l'hybride détecte toutes les instances des trois
scénarios, avec le meilleur équilibre précision/rappel et une
justification lisible pour chaque alerte. Ces chiffres viennent de
données simulées enrichies : ils valident la méthode en laboratoire, pas
une performance en production. »

## Démonstration de soutenance

Dans le dashboard (ou via l'API) : importer d'abord
`data/demo_normal.json` (aucune alerte), puis
`data/demo_changement_privileges.json` : l'alerte critique apparaît sur
`AttachUserPolicy` avec sa justification (policy d'administration sur
soi-même, IP jamais vue, écritures IAM rapprochées).

## Limites

- Données **simulées** : elles valident la méthode en laboratoire, elles ne
  prouvent pas une généralisation au vrai cloud (personas, IP et rythmes
  réels sont plus variés, les attaquants s'adaptent).
- Prévalence des attaques enrichie (18,4 % des événements de test) :
  en production, la précision chuterait mécaniquement.
- Périmètre : management events IAM/STS/CloudTrail, pas les data events
  (S3, Lambda), pas de remédiation automatique, pas un remplacement de
  GuardDuty ou d'IAM Access Analyzer.
- Le profil d'habitudes est figé après le train : en production il
  faudrait le mettre à jour et gérer la dérive des comportements.
- Cold start : une identité nouvelle est jugée sur les règles connues
  uniquement, le temps d'apprendre son profil ; une attaque comportementale
  subtile d'une identité inconnue peut donc passer inaperçue au début.
- La fusion apprise dépend de la validation : si les comportements réels
  s'en écartent, ses coefficients doivent être réappris sur des données
  étiquetées récentes.

## Feuille de route (9 semaines)

| Semaine | Tâche | État dans ce dépôt |
|---|---|---|
| S1 | Définir 3 scénarios IAM | `generator.py` : escalade, persistance, reconnaissance/évasion |
| S2 | Générer JSON et labels | `scripts/generate_data.py`, annotations séparées |
| S3 | Baseline règles | `rules.py` |
| S4 | Extraction comportementale | `features.py` (identité × 15 min) |
| S5 | Isolation Forest / RF | `ml.py` |
| S6 | API ingestion + scoring | `api/main.py` |
| S7 | Chronologie et dashboard | `dashboard/app.py` |
| S8 | Tests FPR et erreurs | `tests/`, `evaluation.py`, `results/evaluation.json` |
| S9 | Démonstration | fichiers `data/demo_*.json`, boutons démo du dashboard |
