# Projet Cryptographie messagerieRSA - WYBOUW Esteban & FIACRE Louis

Sommaire
- Présentation du projet OK
- comment on installe OK
- Protocole OK
- Architecture du projet
- Benchmark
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

## Environnement de simulation MITM

Un environnement Compose séparé est disponible dans `docker-compose.mitm.yaml`.
Il démarre une copie isolée du frontend, du backend et de la base de données sur
`http://localhost:8081`. Les requêtes API suivent le chemin
`frontend -> proxy -> attacker app -> backend`.

Le service `attacker` est une application FastAPI. `app/main.py` reçoit les
requêtes, `app/backend_client.py` communique avec le backend et
`app/scenario.py` décide du traitement. Le scénario fourni (`PassThroughScenario`)
transmet les requêtes sans modifier les données. Le code de transformation
cryptographique n'est pas implémenté.

Lancer cet environnement avec :

```sh
docker compose -f docker-compose.mitm.yaml up --build
```

Il utilise ses propres volumes et ne publie que le port `8081` sur l'hôte.
L'environnement Compose normal reste indépendant. Le service `attacker` n'est
accessible que sur le réseau interne Compose.

### Piste pour la gestion du départ ou du retrait d'un membre d'un groupe après l'initiation

Ce sujet sera abordé sérieusement qu'après avoir fini la comparaison entre RSA et ECDH.

Si on donne la même clé à tous les membres, peu importe la date à laquelle ils ont rejoint ou quitté, même si les messages qui ne les concernent pas ne leur sont pas envoyés, ils possèdent quand même la clé permettant de les déchiffrer. Une solution proposée pour ce problème est de créer une nouvelle conversation à chaque modification de la liste des membres du groupe et de regrouper ces "sous conversations" en un grand groupe. Du côté du frontend, les conversations d'un même groupe sont concaténées sans bordures, ce qui donne l'illusion d'avoir une conversation unique. Chaque utilisateur ne peut alors déchiffrer qu'uniquement les messages émis lorsqu'ils étaient membre du groupe. Chacun des membres ne verra donc pas forcément la même liste de messages, mais leur affichage n'en sera pas impacté.