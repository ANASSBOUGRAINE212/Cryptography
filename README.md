# CryptoShield

> **English** | [Français](#français)

---

## English

### Overview

CryptoShield is an educational encrypted-messaging application that demonstrates applied cryptography through a real, working full-stack project. It pairs a Flutter mobile client with a Python microservices backend and a library of hand-implemented cryptographic algorithms written from scratch. The goal is to show, step by step, how encryption works inside a modern messaging app — from AES block operations to RSA key wrapping, digital signatures, and a custom TLS-inspired handshake.

> ⚠️ **For learning only.** The backend can read all messages; RSA private keys are stored in the development database. Do **not** use this for sensitive data.

---

### Project Structure

```
CryptoShield/
├── backend/                        # Python microservices
│   ├── app/
│   │   ├── main.py                 # All shared route handlers, DB logic, auth
│   │   └── static/monitor.html    # Admin crypto-activity dashboard
│   ├── crypto/                     # Hand-implemented algorithms
│   │   ├── AES128/                 # AES-128 block cipher (10 rounds)
│   │   ├── AES192/                 # AES-192 block cipher (12 rounds)
│   │   ├── AES256/                 # AES-256 block cipher (14 rounds)
│   │   ├── CBC/                    # CBC mode with PKCS#7 padding
│   │   ├── CMAC/                   # AES-CMAC (RFC 4493)
│   │   ├── GCM/                    # AES-GCM with GHASH
│   │   ├── MD5/                    # MD5 hash
│   │   ├── SHA256/                 # SHA-256 and HMAC-SHA-256
│   │   ├── RSA/
│   │   │   ├── rsa.py              # Textbook RSA-2048 (Miller-Rabin, mod inverse)
│   │   │   ├── rsa_pss.py          # RSASSA-PSS signatures with SHA-256
│   │   │   └── hybrid_encryption.py# RSA key wrapping + AES mode selection
│   │   ├── TLS/                    # Custom TLS-inspired teaching protocol
│   │   └── algorithm_manager.py   # Interactive CLI encryption demo
│   ├── services/
│   │   ├── gateway.py              # API gateway (port 8080)
│   │   ├── identity/               # Auth service (port 8101)
│   │   ├── contacts/               # Contacts service (port 8102)
│   │   ├── messaging/              # Messaging service (port 8103)
│   │   ├── security/               # Security-profile service (port 8104)
│   │   └── monitor/                # Admin monitor service (port 8105)
│   ├── run_services.py             # Local launcher (no Docker required)
│   ├── requirements.txt
│   └── Dockerfile
├── mobile/                         # Flutter client app
│   └── lib/
│       ├── main.dart               # App entry point and all screens
│       ├── models.dart             # Data models
│       └── services/               # HTTP + WebSocket client, secure storage
├── docker-compose.yml              # Full containerized stack
├── run_backend.bat                 # Windows one-click launcher
├── run_tls.bat / run_tls.sh        # TLS demo launcher
└── README.md                       # This file
```

---

### Architecture

```
Flutter Mobile App
        │
        │  HTTP REST + WebSocket
        ▼
  API Gateway :8080
  (services/gateway.py)
        │
        ├── /auth/*          → Identity  :8101
        ├── /users           ┐
        ├── /contacts/*      │ Contacts  :8102
        ├── /friend-requests ┘
        ├── /pins/*          ┐
        ├── /safety/*        ┘ Contacts  :8102
        ├── /messages/*      ┐
        ├── /groups/*        ├ Messaging :8103
        ├── /ws  (WS)        ┘
        ├── /security/*      → Security  :8104
        └── /monitor/*       → Monitor   :8105

All services share:
  backend/app/main.py        (unified route handlers + business logic)
  backend/app/cryptoshield.sqlite3   (single SQLite database)
```

Each microservice is a thin slice produced by `services/factory.py`. All route handlers live in `backend/app/main.py`; `create_service(name, owns_path)` copies only the matching routes into a separate FastAPI app. This keeps every bit of business logic in one place while still running as independent processes.

---

### Cryptographic Algorithms

All algorithms are hand-implemented in Python without external crypto libraries for the core logic.

| Algorithm | Location | Description |
|-----------|----------|-------------|
| **AES-128** | `crypto/AES128/` | Full block cipher: S-box, ShiftRows, MixColumns, KeyExpansion (10 rounds) |
| **AES-192** | `crypto/AES192/` | Same structure, 12 rounds, 192-bit key |
| **AES-256** | `crypto/AES256/` | Same structure, 14 rounds, 256-bit key |
| **CBC** | `crypto/CBC/cbc.py` | Cipher-Block Chaining with PKCS#7 padding, random IV |
| **CMAC** | `crypto/CMAC/cmac.py` | AES-CMAC per RFC 4493 — K1/K2 subkey derivation, CBC-MAC chain |
| **GCM** | `crypto/GCM/gcm.py` | AES-GCM — GHASH (GF(2¹²⁸)), CTR mode, 96-bit IV, 128-bit tag |
| **SHA-256** | `crypto/SHA256/sha256.py` | Full compression function, HMAC-SHA-256 |
| **MD5** | `crypto/MD5/md5.py` | Full MD5 — used for CBC message integrity checks |
| **RSA-2048** | `crypto/RSA/rsa.py` | Key generation (Miller-Rabin), encrypt/decrypt integers, e=65537 |
| **RSA-PSS** | `crypto/RSA/rsa_pss.py` | RSASSA-PSS sign/verify with SHA-256 and MGF1, 32-byte salt |
| **Hybrid RSA+AES** | `crypto/RSA/hybrid_encryption.py` | Random AES key → encrypt message → RSA-wrap key → package as JSON |
| **TLS protocol** | `crypto/TLS/tls.py` | Teaching handshake: DH key exchange, HKDF, cert verify, AES-GCM records |

#### Threat-level security profiles

The security service reads `crypto/attack_signal.txt` and selects the encryption profile automatically:

| Level | File value | AES variant | Mode | Additional protection |
|-------|-----------|-------------|------|-----------------------|
| Normal | `0` | AES-128 (user-selectable 128/192/256) | CBC | RSA-PSS signature on envelope |
| Elevated | `1` | AES-192 | CBC-CMAC | CMAC over IV+ciphertext |
| High threat | `2` | AES-256 | GCM | Authenticated encryption |

---

### Services

| Service | Port | Responsibilities |
|---------|------|-----------------|
| **Gateway** | 8080 | Routes all HTTP and WebSocket traffic; `/health` aggregate check |
| **Identity** | 8101 | Registration (PBKDF2-SHA-256, 310 000 rounds), login, bearer token issuance |
| **Contacts** | 8102 | User discovery, friend requests, chat pins, block/report |
| **Messaging** | 8103 | Send/receive/edit/delete messages, attachments, group chat, WebSocket push |
| **Security** | 8104 | Threat signal read/write, AES profile selection, TLS certificate info |
| **Monitor** | 8105 | Password-protected admin dashboard: users, public keys, decrypted messages |

---

### Quick Start

#### Option 1 — Local Python (no Docker)

```bash
# Install dependencies
pip install -r backend/requirements.txt

# Windows — start all 6 services
run_backend.bat

# Or directly
python backend/run_services.py
```

The gateway is available at `http://localhost:8080`.

#### Option 2 — Docker Compose

```bash
docker compose up --build
```

Only port 8080 is exposed. Services communicate over the internal Docker network.

#### Mobile App

```bash
cd mobile
flutter pub get

# Android emulator (default API base: http://10.0.2.2:8080)
flutter run

# Physical Android device (replace IP with your machine's LAN address)
flutter run --dart-define=API_BASE_URL=http://192.168.1.X:8080
```

#### Interactive Crypto CLI Demo

```bash
# From project root
python -m backend.crypto.algorithm_manager
```

#### TLS Learning Demo

```bash
# Windows
run_tls.bat

# Linux / macOS
bash run_tls.sh
```

#### Run Crypto Tests

```bash
python -B -m unittest discover -s backend/tests -v
```

---

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CRYPTOSHIELD_DB` | `backend/app/cryptoshield.sqlite3` | SQLite database path |
| `CRYPTOSHIELD_TOKEN_SECRET` | `local-development-secret-...` | HMAC key for bearer tokens — **change before deploying** |
| `CRYPTOSHIELD_MONITOR_PASSWORD` | *(empty — monitor disabled)* | HTTP Basic password for the admin monitor |
| `CRYPTOSHIELD_ATTACK_SIGNAL` | `backend/crypto/attack_signal.txt` | Threat-level file path |
| `CRYPTOSHIELD_GATEWAY_PORT` | `8080` | Gateway listening port (local mode) |

---

### Security Scope

This project is for learning applied cryptography and is **not production-ready**:

- The backend decrypts and can read all messages in plaintext.
- RSA-2048 private keys are stored in the development SQLite database.
- Hand-written cryptographic algorithms have not been audited.
- The custom TLS protocol is not standard TLS/HTTPS and is not interoperable with any real TLS stack.
- The JWT-like bearer tokens use HMAC-SHA-256 (not a standard JWT library).

For a real-world app, use a mature E2E encryption library (e.g., Signal Protocol), never store private keys server-side, and use standard TLS throughout.

---

---

## Français

### Vue d'ensemble

CryptoShield est une application de messagerie chiffrée à but pédagogique qui démontre la cryptographie appliquée à travers un projet fullstack réel et fonctionnel. Elle associe un client mobile Flutter à un backend Python en microservices, ainsi qu'une bibliothèque d'algorithmes cryptographiques implémentés à la main depuis zéro. L'objectif est de montrer, étape par étape, comment fonctionne le chiffrement dans une application de messagerie moderne — des opérations sur les blocs AES jusqu'à l'enveloppement de clés RSA, les signatures numériques et un protocole de poignée de main inspiré de TLS.

> ⚠️ **Usage pédagogique uniquement.** Le backend peut lire tous les messages ; les clés privées RSA sont stockées dans la base de données de développement. Ne **pas** utiliser pour des données sensibles.

---

### Structure du projet

```
CryptoShield/
├── backend/                        # Microservices Python
│   ├── app/
│   │   ├── main.py                 # Tous les gestionnaires de routes, logique BDD, auth
│   │   └── static/monitor.html    # Tableau de bord admin de surveillance
│   ├── crypto/                     # Algorithmes implémentés à la main
│   │   ├── AES128/                 # Chiffrement par blocs AES-128 (10 tours)
│   │   ├── AES192/                 # Chiffrement par blocs AES-192 (12 tours)
│   │   ├── AES256/                 # Chiffrement par blocs AES-256 (14 tours)
│   │   ├── CBC/                    # Mode CBC avec padding PKCS#7
│   │   ├── CMAC/                   # AES-CMAC (RFC 4493)
│   │   ├── GCM/                    # AES-GCM avec GHASH
│   │   ├── MD5/                    # Hachage MD5
│   │   ├── SHA256/                 # SHA-256 et HMAC-SHA-256
│   │   ├── RSA/
│   │   │   ├── rsa.py              # RSA-2048 textbook (Miller-Rabin, inverse mod)
│   │   │   ├── rsa_pss.py          # Signatures RSASSA-PSS avec SHA-256
│   │   │   └── hybrid_encryption.py# Enveloppement RSA + sélection du mode AES
│   │   ├── TLS/                    # Protocole pédagogique inspiré de TLS
│   │   └── algorithm_manager.py   # Démo CLI interactive de chiffrement
│   ├── services/
│   │   ├── gateway.py              # Passerelle API (port 8080)
│   │   ├── identity/               # Service d'authentification (port 8101)
│   │   ├── contacts/               # Service contacts (port 8102)
│   │   ├── messaging/              # Service messagerie (port 8103)
│   │   ├── security/               # Service profil de sécurité (port 8104)
│   │   └── monitor/                # Service moniteur admin (port 8105)
│   ├── run_services.py             # Lanceur local (sans Docker)
│   ├── requirements.txt
│   └── Dockerfile
├── mobile/                         # Application cliente Flutter
│   └── lib/
│       ├── main.dart               # Point d'entrée et tous les écrans
│       ├── models.dart             # Modèles de données
│       └── services/               # Client HTTP + WebSocket, stockage sécurisé
├── docker-compose.yml              # Stack conteneurisée complète
├── run_backend.bat                 # Lanceur Windows en un clic
├── run_tls.bat / run_tls.sh        # Lanceur de la démo TLS
└── README.md                       # Ce fichier
```

---

### Architecture

```
Application Mobile Flutter
        │
        │  REST HTTP + WebSocket
        ▼
  Passerelle API :8080
  (services/gateway.py)
        │
        ├── /auth/*          → Identity  :8101
        ├── /users           ┐
        ├── /contacts/*      │ Contacts  :8102
        ├── /friend-requests ┘
        ├── /pins/*          ┐
        ├── /safety/*        ┘ Contacts  :8102
        ├── /messages/*      ┐
        ├── /groups/*        ├ Messaging :8103
        ├── /ws  (WS)        ┘
        ├── /security/*      → Security  :8104
        └── /monitor/*       → Monitor   :8105

Tous les services partagent :
  backend/app/main.py        (gestionnaires de routes unifiés + logique métier)
  backend/app/cryptoshield.sqlite3   (base de données SQLite unique)
```

Chaque microservice est une tranche produite par `services/factory.py`. Tous les gestionnaires de routes résident dans `backend/app/main.py` ; `create_service(name, owns_path)` copie uniquement les routes correspondantes dans une application FastAPI séparée.

---

### Algorithmes cryptographiques

Tous les algorithmes sont implémentés à la main en Python, sans bibliothèques cryptographiques externes pour la logique principale.

| Algorithme | Emplacement | Description |
|------------|-------------|-------------|
| **AES-128** | `crypto/AES128/` | Chiffrement par blocs complet : S-box, ShiftRows, MixColumns, KeyExpansion (10 tours) |
| **AES-192** | `crypto/AES192/` | Même structure, 12 tours, clé 192 bits |
| **AES-256** | `crypto/AES256/` | Même structure, 14 tours, clé 256 bits |
| **CBC** | `crypto/CBC/cbc.py` | Chaînage de blocs avec padding PKCS#7, IV aléatoire |
| **CMAC** | `crypto/CMAC/cmac.py` | AES-CMAC per RFC 4493 — dérivation des sous-clés K1/K2, chaîne CBC-MAC |
| **GCM** | `crypto/GCM/gcm.py` | AES-GCM — GHASH (GF(2¹²⁸)), mode CTR, IV 96 bits, tag 128 bits |
| **SHA-256** | `crypto/SHA256/sha256.py` | Fonction de compression complète, HMAC-SHA-256 |
| **MD5** | `crypto/MD5/md5.py` | MD5 complet — utilisé pour la vérification d'intégrité en mode CBC |
| **RSA-2048** | `crypto/RSA/rsa.py` | Génération de clés (Miller-Rabin), chiffrement/déchiffrement d'entiers, e=65537 |
| **RSA-PSS** | `crypto/RSA/rsa_pss.py` | Signature/vérification RSASSA-PSS avec SHA-256 et MGF1, sel 32 octets |
| **Hybride RSA+AES** | `crypto/RSA/hybrid_encryption.py` | Clé AES aléatoire → chiffrement du message → enveloppement RSA → package JSON |
| **Protocole TLS** | `crypto/TLS/tls.py` | Poignée de main pédagogique : DH, HKDF, vérif. cert., enregistrements AES-GCM |

#### Profils de sécurité selon le niveau de menace

Le service de sécurité lit `crypto/attack_signal.txt` et sélectionne automatiquement le profil de chiffrement :

| Niveau | Valeur | Variante AES | Mode | Protection additionnelle |
|--------|--------|-------------|------|--------------------------|
| Normal | `0` | AES-128 (sélectionnable 128/192/256) | CBC | Signature RSA-PSS sur l'enveloppe |
| Élevé | `1` | AES-192 | CBC-CMAC | CMAC sur IV+chiffré |
| Haute menace | `2` | AES-256 | GCM | Chiffrement authentifié |

---

### Services

| Service | Port | Responsabilités |
|---------|------|----------------|
| **Passerelle** | 8080 | Routage HTTP et WebSocket ; vérification agrégée `/health` |
| **Identity** | 8101 | Inscription (PBKDF2-SHA-256, 310 000 itérations), connexion, tokens |
| **Contacts** | 8102 | Découverte d'utilisateurs, demandes d'amis, contacts épinglés, blocage/signalement |
| **Messaging** | 8103 | Envoi/réception/édition/suppression, pièces jointes, groupes, push WebSocket |
| **Security** | 8104 | Lecture/écriture du signal de menace, sélection du profil AES, info certificat TLS |
| **Monitor** | 8105 | Tableau de bord admin protégé par mot de passe : utilisateurs, clés publiques, messages déchiffrés |

---

### Démarrage rapide

#### Option 1 — Python local (sans Docker)

```bash
# Installer les dépendances
pip install -r backend/requirements.txt

# Windows — démarrer les 6 services
run_backend.bat

# Ou directement
python backend/run_services.py
```

La passerelle est disponible sur `http://localhost:8080`.

#### Option 2 — Docker Compose

```bash
docker compose up --build
```

Seul le port 8080 est exposé. Les services communiquent sur le réseau Docker interne.

#### Application mobile

```bash
cd mobile
flutter pub get

# Émulateur Android (URL par défaut : http://10.0.2.2:8080)
flutter run

# Appareil Android physique (remplacer l'IP par l'adresse LAN de la machine)
flutter run --dart-define=API_BASE_URL=http://192.168.1.X:8080
```

#### Démo CLI de cryptographie interactive

```bash
# Depuis la racine du projet
python -m backend.crypto.algorithm_manager
```

#### Démo du protocole TLS pédagogique

```bash
# Windows
run_tls.bat

# Linux / macOS
bash run_tls.sh
```

#### Lancer les tests cryptographiques

```bash
python -B -m unittest discover -s backend/tests -v
```

---

### Variables d'environnement

| Variable | Défaut | Description |
|----------|--------|-------------|
| `CRYPTOSHIELD_DB` | `backend/app/cryptoshield.sqlite3` | Chemin vers la base de données SQLite |
| `CRYPTOSHIELD_TOKEN_SECRET` | `local-development-secret-...` | Clé HMAC pour les tokens — **à changer avant tout déploiement** |
| `CRYPTOSHIELD_MONITOR_PASSWORD` | *(vide — moniteur désactivé)* | Mot de passe HTTP Basic pour le moniteur admin |
| `CRYPTOSHIELD_ATTACK_SIGNAL` | `backend/crypto/attack_signal.txt` | Chemin vers le fichier de niveau de menace |
| `CRYPTOSHIELD_GATEWAY_PORT` | `8080` | Port d'écoute de la passerelle (mode local) |

---

### Périmètre de sécurité

Ce projet est destiné à l'apprentissage de la cryptographie appliquée et n'est **pas prêt pour la production** :

- Le backend déchiffre et peut lire tous les messages en clair.
- Les clés privées RSA-2048 sont stockées dans la base de données SQLite de développement.
- Les algorithmes cryptographiques écrits à la main n'ont pas été audités.
- Le protocole TLS personnalisé n'est pas le TLS/HTTPS standard et n'est pas interopérable avec une vraie pile TLS.
- Les tokens de session utilisent HMAC-SHA-256 (pas une bibliothèque JWT standard).

Pour une application en production, utilisez une bibliothèque de chiffrement de bout en bout éprouvée (ex. : Signal Protocol), ne stockez jamais de clés privées côté serveur, et utilisez le TLS standard partout.
