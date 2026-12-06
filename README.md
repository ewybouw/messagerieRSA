# Projet Cryptographie messagerieRSA - WYBOUW Esteban & FIACRE Louis

## Sommaire
- Présentation du projet
- Installation
- Protocole
- Architecture du projet
- Benchmark RSA/ECDH
- Attaque MITM & compromission du serveur

## Présentation du projet

Dans le cadre de notre projet de cryptographie, nous avons réalisé une application web de messagerie chiffré de bout en bout avec conservation de l'historique des conversations.

Notre objectif était d'abord de développer une messagerie hybride qui utilise un chiffrement symétrique (AES-256-GCM) pour les messages, un échange de clé asymétrique via RSA-OAEP-2048 et des signatures numériques en RSA-PSS pour garantir l'authenticité et l'intégrité des échanges.

Dans un second temps, nous avons évalué via un benchmark les coûts cryptographiques entre l'utilisation de RSA-2048 et ECDH afin de mesurer leurs différences en termes de temps d'exécution et de passage à l'échelle.

Enfin nous avons étudié les attaques du Man-in-the-middle et de la compromission serveur afin d'identifier les limites de notre implémentation.

## Installation

1. **Cloner le dépôt** et se placer dans le dossier du projet :

   ```sh
   git clone https://github.com/ewybouw/messagerieRSA.git
   cd messagerieRSA
   ```

2. **Construire les images et démarrer les services** :

   ```sh
   docker compose up --build -d
   ```

   Au premier démarrage, la base de données MySQL, ses tables et la paire de clés RSA du serveur sont créées automatiquement dans des volumes Docker persistants.

3. **Accéder à l'application** :

   - Interface web : `http://localhost`
   - Documentation de l'API (Swagger) : `http://localhost/api/docs`


## Protocole

### 1. Enregistrement

Tout d'abord, le client vérifie auprès du serveur si le nom d'utilisateur choisi est déjà inscrit afin de ne pas écraser une identité existante (via GET /pki/key/{name}). 
Si l'utilisateur n'existte pas encore, une paire de clé RSA-2048 est générée côté client. La clé privée est gardée soigneusement par l'utilisateur (localstorage) et la clé publique est envoyée au serveur accompagnée du nom d'utilisateur (via POST /pki/register).

{  
&nbsp;&nbsp;&nbsp;name : "Alice",  
&nbsp;&nbsp;&nbsp;pub_key : "..."  
}

Le serveur enregistre le couple nom/clé dans la table pub_keys de la base de donnée.


### 2. Récupération de la clé publique du destinataire

Si un utilisateur cherche à créer une conversation avec d'autres utilisateurs, il va demander au serveur la clé publique des destinataires (via GET /pki/key/{name}). 
Le serveur lui répond en envoyant la clé publique demandée récupéree dans la table pub_keys, sa propre clé publique et une signature effectuée avec sa propre clé privée. L'utilisateur initateur vérifie enfin la signature à l'aide de la clé publique du serveur. Cette signature permet de garantir que la clé publique associé à l'utilisateur demandé est bien certifiée par le serveur PKI.

Note : Après réflexion, nous nous sommes rendu compte qu'il n'est pas très pertinent de vérifier la signature du serveur avec la clé publique justement envoyé avec cette signature, car cela ne resiste pas l'attaque Man in the Middle

```json
{
  "name": "Bob",
  "pub_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "message": "{\"name\":\"Bob\",\"pub_key\":\"-----BEGIN PUBLIC KEY-----...\"}",
  "signature": "<signature RSA-PSS en Base64>",
  "server_public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
}
```

### 3. Création d'une conversation

L'utilisateur initiateur a demandé au serveur les clés publiques de tous les destinataires. 
Il créé ensuite une nouvelle clé AES-256 dédiée à cette conversation et en fait plusieurs copies.
L'une est chiffrée par la clé publique de l'initiateur, les autres, par chacune des clés publiques des destinataires. L'initiateur envoie enfin une requête de création de conversation au serveur (via POST /msg/new), avec son nom, les noms de tous les destinataires, les copies chiffrées de la clé AES, et il signe la clé AES en clair avec sa clé privée en RSA-PSS.

```json
{   
"initiator" : "Alice",  
"receivers" : ["Bob", "Charles"],  
"encrypted_aes_keys" : ["...(ALice)", "...(Bob)", "...(Charles)"],   
"signature" : "..."   
}
```
Côté serveur, l'API vérifie que les membres sont bien inscrits et qu'il y a bien une clé chiffré par participant.
Elle associe un numéro à la conversation (convo_number) et enregistre l'existence de cette dernière sous la forme d'un triplet par membre dans la table "conversations" (numéro de conversation, nom du membre, clé AES chiffrée avec la clé publique du membre).


| `convo_number` | `member_name` | `encrypted_aes_key` |
| --- | --- | --- |
| 7 | Alice | `<clé AES chiffrée pour Alice>` |
| 7 | Bob | `<clé AES chiffrée pour Bob>` |
| 7 | Charles | `<clé AES chiffrée pour Charles>` |
| 9 | Bob | `<autre conversation incluant Bob>` |

### 4. Synchronisation / réception des messages

A la connexion, l'utilisateur demande au serveur toutes les conversations desquelles il est membre ainsi que les listes des membres de ces conversations (via GET /msg/conversations/{member_name}). 
Une fois une conversation sélectionnée, il demande au serveur de lui envoyer la clé AES chiffrée qui lui est attitrée...

```json
     {
       "convo_number": 7,
       "initiator": "Alice",
       "members": ["Alice", "Bob", "Charles"],
       "encrypted_aes_key": "<clé AES chiffrée pour Bob (Base64)>",
       "signature": "<signature RSA-PSS de la clé AES par Alice (Base64)>"
     }
```

...ainsi que les messages chiffrés de la conversation triés par ordre chronologique (via GET /msg/sync/{convo_number}/{member_name}):

```json
     {
       "convo_number": 7,
       "messages": [
         {
           "id": 1,
           "convo_number": 7,
           "sender": "Bob",
           "message": "......",
           "timestamp": "2026-11-06T09:34:00+00:00",
           "signature": "<signature RSA-PSS>"
         }
       ]
     }
```

L'utilisateur déchiffre la clé AES avec sa propre clé privée (en RSA-OAEP) puis vérifie avec la clé publique du créateur de la conversation la signature sur cette clé AES. 
Pour chaque message reçu, le client récupère la clé publique de l'envoyeur, vérifie la signature RSA-PSS, et si elle est valide, déchiffre le message avec AES-256-GCM.

### 5. Envoi d'un message

Une fois le client synchronisé et une conversation sélectionnée, l'utilisateur va pouvoir envoyer un message texte chiffré en utilisant AES-256-GCM avec la clé AES de la conversation sélectionnée, accompagné d'un timestamp, de son nom (l'expéditeur), du numéro de conversation et d'une signature en RSA-PSS

```json
{
  "convo_number": 7,
  "sender": "Bob",
  "message": "<nonce (12 o) + texte chiffré AES-GCM + tag (16 o) en Base64>",
  "timestamp": "2026-11-06T09:34:00+00:00",
  "signature": "<signature RSA-PSS du payload canonique (Base64)>"
}
```

Côté serveur, l'API vérifie que l'envoyeur est bien membre de la conversation et enregistre le message chiffré dans la table "messages".

## Architecture du projet

![schéma architecture](imgs/archi.png)

## Benchmark

Nous avons mis en place un benchmark pour simuler des créations de conversation et des synchronisations pour comparer les agorithmes RSA et ECDH sur des données temporelles.

Pour lancer le benchmark :
```
node --experimental-strip-types frontend\benchmark_rsa_ecdh.ts
```

Voici un example de résultats pour 5 membres et 1000 itérations :

```
Benchmark RSA (1000 itérations, 5 membres) :
┌────────────────────────┬──────────┬──────────┬───────────┬─────────────┬──────────┬─────────────────┬────────────┐
│ (index)                │ min (ms) │ max (ms) │ mean (ms) │ median (ms) │ p95 (ms) │ écart-type (ms) │ total (ms) │
├────────────────────────┼──────────┼──────────┼───────────┼─────────────┼──────────┼─────────────────┼────────────┤
│ Chiffrement RSA-OAEP   │ 0.881    │ 3.105    │ 1.058     │ 1.001       │ 1.403    │ 0.174           │ 1057.825   │
│ Signature RSA-PSS      │ 1.073    │ 2.433    │ 1.281     │ 1.219       │ 1.697    │ 0.193           │ 1280.992   │
│ Temps total création   │ 1.999    │ 4.794    │ 2.339     │ 2.245       │ 2.956    │ 0.3             │ 2338.817   │
│ Déchiffrement RSA-OAEP │ 1.083    │ 3.249    │ 1.263     │ 1.202       │ 1.633    │ 0.192           │ 1263.166   │
│ Vérification RSA-PSS   │ 0.236    │ 0.928    │ 0.315     │ 0.286       │ 0.477    │ 0.082           │ 315.414    │
│ Temps total réception  │ 1.337    │ 3.929    │ 1.579     │ 1.509       │ 2.061    │ 0.247           │ 1578.58    │
└────────────────────────┴──────────┴──────────┴───────────┴─────────────┴──────────┴─────────────────┴────────────┘
Benchmark ECDH (1000 itérations, 5 membres) :
┌──────────────────────────────┬──────────┬──────────┬───────────┬─────────────┬──────────┬─────────────────┬────────────┐
│ (index)                      │ min (ms) │ max (ms) │ mean (ms) │ median (ms) │ p95 (ms) │ écart-type (ms) │ total (ms) │
├──────────────────────────────┼──────────┼──────────┼───────────┼─────────────┼──────────┼─────────────────┼────────────┤
│ Chiffrement ECDH + AES-GCM   │ 1.504    │ 26.099   │ 1.873     │ 1.762       │ 2.438    │ 0.836           │ 1873.113   │
│ Signature RSA-PSS            │ 1.083    │ 7.944    │ 1.253     │ 1.198       │ 1.492    │ 0.279           │ 1252.51    │
│ Temps total création         │ 2.663    │ 28.902   │ 3.126     │ 2.986       │ 3.699    │ 0.986           │ 3125.623   │
│ Déchiffrement ECDH + AES-GCM │ 0.908    │ 34.787   │ 1.12      │ 1.008       │ 1.361    │ 1.2             │ 1119.988   │
│ Vérification RSA-PSS         │ 0.237    │ 13.117   │ 0.32      │ 0.271       │ 0.442    │ 0.432           │ 320.173    │
│ Temps total réception        │ 1.145    │ 47.904   │ 1.44      │ 1.291       │ 1.805    │ 1.62            │ 1440.161   │
└──────────────────────────────┴──────────┴──────────┴───────────┴─────────────┴──────────┴─────────────────┴────────────┘
```
![résultats création](imgs/rsa-ecdh-creation.svg)
![résultats réception](imgs/rsa-ecdh-reception.svg)

On peut y voir ici que RSA est légèrement plus rapide à la création et ECDH à la réception. Cependant, cette différence reste faible et les situations les utilisant, assez rares puisque les messages sont principalement chiffrés et déchiffrés à l'aide d'AES.

## MITM

Dans notre architecture, le serveur central doit donner les clés publiques des utilisateurs. Cependant ceci requiert une certaine confiance en le serveur. Le problème est qu'une infrastructure de confiance comme une PKI est hors de notre champ d'action pour ce projet. Notre projet est donc vulnérable aux attaques Man In The Middle. Nous avons donc réfléchi à la façon dont une attaque MITM pourrait être effectuée.

![mitm création](imgs/mitm-creation.png)
![mitm réception](imgs/mitm-reception.png)
![mitm envoi](imgs/mitm-envoi.png)

Nous avons tenté de l'implémenter pour faire une démonstration, mais les changements requis à l'infrastructure étaient très important et cela aurait représenté un effort considérable pour un résultat déjà connu.

L'attaque est critique si l'attaquant intervient à la création de la conversation. En revanche si ça n'est pas le cas, il ne pourra pas lire les messages, ni les modifier sans invalider la signature. Ainsi les conversations déjà commencées restent en sécurité.

En cas de compromission du serveur, l'attaquant à accès à des outils similaires à une attaque MITM car le serveur n'a pas accès aux données en clair. Ainsi, l'attaquant peut modifier les clés et supprimer les messages mais ne peut pas les lire ni les modifier. Au final au-delà de la suppression possible des messages, l'attaque MITM et la compromission du serveur sont très similaires en termes de conséquences.