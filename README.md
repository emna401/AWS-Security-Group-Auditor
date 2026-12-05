# ☁️ AWS Security Group Auditor

**AWS Security Group Auditor** est un outil d'audit de sécurité Cloud développé en Python utilisant le SDK AWS Boto3. Il permet d'analyser automatiquement les Security Groups Amazon EC2 afin d'identifier les règles réseau trop permissives et les ports sensibles exposés sur Internet.

L'objectif est d'améliorer la sécurité des infrastructures AWS en détectant les mauvaises configurations réseau et en proposant des recommandations de remédiation.

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3.8%2B-blue?logo=python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)" alt="Python">   \<img src="[https://img.shields.io/badge/AWS-Boto3-orange?logo=amazonaws](https://img.shields.io/badge/AWS-Boto3-orange?logo=amazonaws)" alt="AWS Boto3">   \<img src="[https://img.shields.io/badge/License-MIT-green](https://img.shields.io/badge/License-MIT-green)" alt="MIT License">   \<img src="[https://img.shields.io/badge/Cloud-Security-blue](https://img.shields.io/badge/Cloud-Security-blue)" alt="Cloud Security"> \</p>

---

## 📋 Table des matières

- [Présentation du projet](#-présentation-du-projet)
- [Fonctionnalités principales](#-fonctionnalités-principales)
- [Ports et risques détectés](#-ports-et-risques-détectés)
- [Prérequis](#-prérequis)
- [Installation](#-installation)
- [Configuration AWS](#-configuration-aws)
- [Utilisation](#-utilisation)
- [Options disponibles](#-options-disponibles)
- [Exemple de sortie](#-exemple-de-sortie)
- [Rapport JSON](#-rapport-json)
- [Politique IAM recommandée](#-politique-iam-recommandée)
- [Structure du projet](#-structure-du-projet)
- [Sécurité et bonnes pratiques](#-sécurité-et-bonnes-pratiques)
- [Avertissement légal](#-avertissement-légal)
- [Licence](#-licence)
- [Auteur](#-auteur)

---

## 🎯 Présentation du projet

Les Security Groups AWS jouent un rôle essentiel dans la protection des ressources hébergées sur Amazon EC2. Une mauvaise configuration des règles entrantes peut exposer des services sensibles à Internet et augmenter les risques de compromission.

**AWS Security Group Auditor** automatise l'analyse de ces configurations pour identifier notamment :

- Les ports critiques accessibles depuis toutes les adresses IP (`0.0.0.0/0`).
- Les services sensibles exposés publiquement.
- Les règles réseau trop permissives.
- Les configurations nécessitant une vérification de sécurité.

L'outil utilise Boto3 pour interroger l'API EC2 et générer un rapport permettant d'identifier les risques et de faciliter leur correction.

## 🚀 Fonctionnalités principales

### 🔍 1. Audit automatisé des Security Groups

- Récupération des Security Groups d'une région AWS.
- Analyse des règles entrantes (Inbound Rules).
- Identification des ports exposés publiquement.
- Vérification des plages CIDR autorisées.

### 🚨 2. Détection des ports critiques

Détection des services sensibles accessibles depuis Internet, notamment :

- SSH (22)
- RDP (3389)
- MongoDB (27017)
- Redis (6379)
- MySQL (3306)
- Elasticsearch (9200)
- Memcached (11211)

### 📊 3. Reporting

- Affichage des résultats directement dans le terminal.
- Résumé des vulnérabilités détectées.
- Classification des risques par niveau de criticité.
- Export automatique des résultats au format JSON.

### 🎨 4. Interface terminal colorée

Utilisation de la bibliothèque Colorama pour améliorer la lisibilité des résultats :

- 🔴 Rouge : problèmes critiques.
- 🟡 Jaune : avertissements.
- 🟢 Vert : opérations réussies.

### ☁️ 5. Intégration AWS

Utilisation de Boto3 pour communiquer avec les services AWS et récupérer les configurations des Security Groups EC2.

---

## 🔐 Ports et risques détectés

| Port  | Service       | Risque potentiel                                 |
| ----- | ------------- | ------------------------------------------------ |
| 22    | SSH           | Accès distant non autorisé                       |
| 3389  | RDP           | Exposition du bureau à distance                  |
| 27017 | MongoDB       | Accès non autorisé aux bases de données          |
| 6379  | Redis         | Exposition des données et services               |
| 3306  | MySQL         | Accès non autorisé à la base de données          |
| 9200  | Elasticsearch | Exposition des données indexées                  |
| 11211 | Memcached     | Exposition du service et risques d'amplification |

**Règle de sécurité importante :** les services sensibles ne doivent pas être exposés directement à Internet sans justification et mesures de protection adaptées.

---

## 🛠️ Prérequis

Avant d'utiliser le projet, assurez-vous de disposer des éléments suivants :

- Python 3.8 ou version supérieure.
- Un compte AWS.
- AWS CLI installé.
- Des credentials AWS configurés.
- Une politique IAM autorisant l'action `ec2:DescribeSecurityGroups`.

### Technologies utilisées

| Technologie   | Utilisation                           |
| ------------- | ------------------------------------- |
| Python        | Développement de l'outil              |
| Boto3         | Interaction avec les API AWS          |
| Colorama      | Affichage coloré dans le terminal     |
| Python-dotenv | Gestion des variables d'environnement |
| AWS EC2       | Récupération des Security Groups      |

---

## 📥 Installation

### 1. Cloner le repository

```bash
git clone https://github.com/emna401/aws-security-group-auditor.git
```

### 2. Accéder au dossier

```bash
cd aws-security-group-auditor
```

### 3. Créer un environnement virtuel

**Linux / macOS :**

```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows :**

```powershell
python -m venv venv
venv\Scripts\activate
```

### 4. Installer les dépendances

```bash
pip install boto3 colorama python-dotenv
```

Ou, si le fichier `requirements.txt` est disponible :

```bash
pip install -r requirements.txt
```

---

## ⚙️ Configuration AWS

L'outil utilise les credentials AWS pour accéder aux informations des Security Groups.

### 1. Configurer AWS CLI

Exécuter :

```bash
aws configure
```

Renseigner les informations demandées :

```text
AWS Access Key ID: YOUR_ACCESS_KEY
AWS Secret Access Key: YOUR_SECRET_KEY
Default region name: eu-west-1
Default output format: json
```

### 2. Vérifier la configuration

```bash
aws sts get-caller-identity
```

Cette commande permet de vérifier que les credentials AWS sont correctement configurés.

**Important :** ne jamais publier les clés d'accès AWS dans un repository GitHub.

---

## 💻 Utilisation

### 1. Lancer un audit

Pour analyser les Security Groups de la région AWS configurée par défaut :

```bash
python3 auditor.py
```

Sous Windows, tu peux également utiliser :

```powershell
python auditor.py
```

Le script va :

1. Établir une connexion avec AWS.
2. Récupérer les Security Groups disponibles.
3. Analyser les règles entrantes.
4. Identifier les ports critiques exposés.
5. Afficher un résumé des risques.
6. Générer un rapport JSON.

### 2. Spécifier une région AWS

Si cette option est implémentée dans le script :

```bash
python3 auditor.py --region eu-west-1
```

### 3. Personnaliser le fichier de sortie

Si cette option est implémentée :

```bash
python3 auditor.py --output rapport_custom.json
```

---

## 📊 Exemple de sortie

Exemple illustratif d'un audit réalisé sur une infrastructure AWS :

```text
🚀 Démarrage de l'audit des Security Groups AWS...

✅ Connexion AWS établie
📊 3 Security Group(s) trouvé(s)

============================================================
          🚨 RAPPORT D'AUDIT DE SÉCURITÉ AWS 🚨
============================================================

📅 Date: 2026-12-06 14:30:00

📊 Résumé des vulnérabilités trouvées:

🔴 CRITIQUE: 1
⚠️  WARNING: 1

------------------------------------------------------------
🔴 PROBLÈMES CRITIQUES (À CORRIGER IMMÉDIATEMENT)
------------------------------------------------------------

📦 Groupe: default (sg-12345678)

🔴 PORT CRITIQUE 22 ouvert à 0.0.0.0/0!

📝 Service: SSH - Accès shell à distance

🔧 Correction:
Restreindre le CIDR à une IP spécifique
ou utiliser un Bastion Host.

------------------------------------------------------------
⚠️ WARNINGS
------------------------------------------------------------

📦 Groupe: web-sg (sg-87654321)

🟡 Port 80 ouvert à 0.0.0.0/0
(Vérifier si nécessaire)

------------------------------------------------------------
💡 RECOMMANDATIONS
------------------------------------------------------------

1. 🔴 PORTS CRITIQUES (22, 3389, 27017, etc.)

   → Ne pas les ouvrir à 0.0.0.0/0.
   → Utiliser des IPs spécifiques ou un VPN/Bastion.

2. 🟡 PRINCIPE DU MOINDRE PRIVILÈGE

   → Ouvrir uniquement les ports nécessaires.
   → Autoriser uniquement les IPs qui en ont besoin.

============================================================

✅ Audit terminé!

📄 Rapport exporté dans audit_report.json
```

---

## 📄 Rapport JSON

L'outil génère un fichier `audit_report.json` contenant les résultats structurés de l'audit.

Ce format facilite :

- L'archivage des résultats.
- L'analyse des configurations à risque.
- L'intégration avec d'autres outils de sécurité.
- L'exploitation automatisée des résultats.

Exemple de structure :

```json
{
  "audit_date": "2026-12-06 14:30:00",
  "region": "eu-west-1",
  "total_security_groups": 3,
  "vulnerabilities": {
    "critical": 1,
    "warning": 1
  },
  "findings": [
    {
      "security_group": "default",
      "security_group_id": "sg-12345678",
      "port": 22,
      "service": "SSH",
      "cidr": "0.0.0.0/0",
      "severity": "CRITICAL",
      "recommendation": "Restrict access to trusted IP addresses"
    }
  ]
}
```

*Exemple de données fictives à adapter au format réellement produit par le script.*

---

## 🔑 Politique IAM recommandée

Pour respecter le principe du moindre privilège, il est recommandé d'utiliser un utilisateur ou un rôle IAM disposant uniquement des permissions nécessaires à l'audit.

Politique IAM minimale :

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "ec2:DescribeSecurityGroups",
            "Resource": "*"
        }
    ]
}
```

Cette politique autorise la lecture des configurations des Security Groups sans permettre leur modification.

---

## 📂 Structure du projet

```text
aws-security-group-auditor/
│
├── auditor.py
│   └── Script principal d'audit AWS
│
├── requirements.txt
│   └── Dépendances Python
│
├── README.md
│   └── Documentation du projet
│
├── audit_report.json
│   └── Exemple de rapport généré
│
├── .gitignore
│   └── Fichiers et dossiers ignorés par Git
│
└── LICENSE
    └── Licence MIT
```

---

## 🛡️ Sécurité et bonnes pratiques

Pour garantir la sécurité de l'environnement AWS :

- Utiliser un utilisateur IAM avec des permissions minimales.
- Ne jamais publier les Access Keys et Secret Keys.
- Éviter de stocker les credentials dans le code source.
- Utiliser AWS CLI ou des rôles IAM pour gérer les accès.
- Vérifier les règles entrantes et sortantes des Security Groups.
- Restreindre les accès aux ports sensibles.
- Réaliser les audits régulièrement.

### Fichier `.gitignore` recommandé

```gitignore
# Environnement virtuel
venv/
.venv/

# Python
__pycache__/
*.pyc

# Credentials et configuration locale
.env
.aws/
credentials

# Rapports contenant potentiellement des informations sensibles
audit_report.json
rapport_custom.json
```

---

## ⚠️ Avertissement légal

Cet outil est destiné exclusivement à des fins éducatives et aux audits de sécurité des infrastructures AWS appartenant à l'utilisateur ou pour lesquelles une autorisation explicite a été accordée.

Toute utilisation non autorisée est interdite.

L'auteur décline toute responsabilité en cas d'utilisation abusive ou illégale de cet outil.

---

## 📄 Licence

Ce projet est distribué sous licence **MIT**.

Consultez le fichier [LICENSE](LICENSE) pour plus d'informations.

---

## 👩‍💻 Auteur

**Emna Daoud**

Étudiante en Master Professionnel Audit et Sécurité Informatique, intéressée par la cybersécurité, l'audit de sécurité et la sécurité Cloud.

- **GitHub :** [github.com/emna401](https://github.com/emna401)
- **LinkedIn :** [linkedin.com/in/daoud-emna](https://linkedin.com/in/daoud-emna)
- **Portfolio :** [emna-portfolio.netlify.app](https://emna-portfolio.netlify.app)

---

\<p align="center">
&#x20; \<b>☁️ Securing AWS Infrastructure Through Automated Security Auditing\</b>
\</p>
