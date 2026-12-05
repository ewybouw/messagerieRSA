# messagerieRSA

## Protocole

### Enregistrement

Une paire de clé RSA est générée côté client. La clé privée est gardée soigneusement par l'utilisateur, la clé publique est envoyée au serveur accompagnée d'un nom d'utilisateur

{  
&nbsp;&nbsp;&nbsp;name : "Alice",  
&nbsp;&nbsp;&nbsp;pub_key : "..."  
}

Le serveur enregistre le couple nom/clé dans la base de donnée.

### Récupération de la clé publique du destinataire

Si un utilisateur cherche à créer une conversation avec d'autres utilisateurs, il va demander au serveur la clé publique des destinataires à travers un endpoint dédié. Le serveur répond avec la clé publique demandée, sa propre clé publique et une signature. Le demandeur vérifie enfin la signature à l'aide de la clé publique du serveur.

{   
&nbsp;&nbsp;&nbsp;pub_key_user : "...",   
&nbsp;&nbsp;&nbsp;pub_key_server : "...",   
&nbsp;&nbsp;&nbsp;signature : "..."   
}

### Création d'une conversation

L'utilisateur initiateur demande au serveur les clés publiques de tous les destinataires. Ensuite, il crée une nouvelle clé AES et en crée plusieurs copies. L'une est chiffrée par la clé publique de l'initiateur, les autres, par chacune des clés publiques des destinataires. L'initiateur envoie enfin une requête de création de conversation au serveur, avec son nom, les noms de tous les destinataires, les copies chiffrées de la clé AES, et une signature (à partir de la clé AES en clair).

{   
&nbsp;&nbsp;&nbsp;initiator : "Alice",  
&nbsp;&nbsp;&nbsp;receivers : ["Bob", "Charles"],  
&nbsp;&nbsp;&nbsp;encrypted_aes_keys : ["...(ALice)", "...(Bob)", "...(Charles)"],   
&nbsp;&nbsp;&nbsp;signature : "..."   
}

Le serveur associe un numéro libre à la conversation et enregistre l'existence de cette dernière sous la forme d'un triplet par membre (numéro de conversation, nom du membre, clé AES chiffrée avec la clé publique du membre)

7 | Alice&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;| ...(Alice)  
7 | Bob&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;| ...(Bob)  
7 | Charles | ...(Charles)  
9 | Bob&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;| ***(Bob) <- autre conversation incluant Bob  

### Synchronisation / réception des messages

A la connexion, l'utilisateur demande au serveur toutes les conversations desquelles il est membre, et les listes des membres de ces conversations. Une fois une conversation sélectionnée, il demande au serveur de lui envoyer la clé AES chiffrée qui lui est attitrée, ainsi que tous les messages associés à cette conversation.

{  
&nbsp;&nbsp;&nbsp;convo_number : 7,  
&nbsp;&nbsp;&nbsp;key : "...",  
&nbsp;&nbsp;&nbsp;messages : [{...}, {...}, {...}, ...]  
}

L'utilisateur déchiffre la clé AES avec sa propre clé privée et utilie la clé AES déchiffrée pour déchiffrer les messages.

### Envoi d'un message

Une fois le client synchronisé et une conversation sélectionnée, l'utilisateur va pouvoir envoyer un message texte, chiffré avec la clé AES de la conversation sélectionnée, accompagné d'un timestamp, de son nom (l'expéditeur), du numéro de conversation, (et d'une signature ?)

{  
&nbsp;&nbsp;&nbsp;message : "fnsueheznf...",  
&nbsp;&nbsp;&nbsp;convo_number : 7,  
&nbsp;&nbsp;&nbsp;sender : "Bob",  
&nbsp;&nbsp;&nbsp;timestamp : "2026-11-06T09:34:00Z",  
&nbsp;&nbsp;&nbsp;(signature : "...")  
}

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