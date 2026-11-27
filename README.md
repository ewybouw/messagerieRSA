# messagerieRSA

## Vault (local persistent storage)

The Compose Vault service uses file storage in a Docker named volume and is bound to localhost. TLS is disabled for this local-only setup; do not expose port 8200 to a network.

Run one script from the repository root; it starts Vault, initializes it on first use, unseals it on later runs, configures KV v2 and the backend AppRole, stores database credentials in Vault, updates `VAULT_ROLE_ID` and `VAULT_SECRET_ID` in the ignored root `.env`, then starts the services:

```powershell
.\scripts\setup-vault.ps1
```

Or, from Bash (requires `python3`, `curl`, and Docker Compose):

```bash
bash ./scripts/setup-vault.sh
```

The script saves Vault's five unseal shares, root token, and AppRole credentials in `.vault-local/credentials.json`. This file is git-ignored and the scripts restrict its local permissions, but it contains powerful secrets: do not share or commit it, and keep a secure backup. The backend receives only an AppRole credential restricted to reading its database credentials and managing its server signing key; it never receives the root token or the MySQL root password.

On first setup, the script generates database and MySQL root passwords and stores them at `secret/messagerie/database` and `secret/messagerie/mysql-root`. The backend reads the application database name, username, and password directly from Vault when it starts; the script supplies the database and root credentials to the MySQL container from process memory so the image can initialize its database. They are not written to `.env`. Run the setup script to start/recreate the services; running `docker compose up` directly requires those MySQL variables to be provided.

On first backend startup, the existing signing key is migrated from `/data/.env` into `secret/messagerie/server-signing-key`, or a new one is generated in Vault if none exists. After a successful migration the private-key line is removed from the legacy file. Vault seals when its container restarts; rerun the script to unseal it and restart the services. If resetting Vault while keeping an existing `mysql_data` volume, restore the matching database credentials into Vault before starting MySQL; changing the container environment does not change accounts in an already-initialized MySQL data directory. Do not run `docker compose down -v` unless you intend to delete Vault and database data.

For the first switch from the old hard-coded database passwords, start with a fresh MySQL volume so its accounts match the new Vault-generated passwords. This permanently deletes the database contents. To remove only that volume in PowerShell:

```powershell
docker compose down
$mysqlVolumes = @(docker volume ls --filter label=com.docker.compose.volume=mysql_data --format '{{.Name}}')
$mysqlVolumes
if ($mysqlVolumes.Count -ne 1) { throw 'Expected exactly one mysql_data volume; inspect the list before continuing.' }
docker volume rm $mysqlVolumes[0]
.\scripts\setup-vault.ps1
```

The generated passwords are stored in Vault once and reused on later setup runs; they are not rotated on every Compose restart.

This is a simple local setup, not production hardening: it uses HTTP and file storage, and a compromised Docker host can access the volume and the backend's AppRole credentials. Client private keys should remain in users' browsers and must never be stored in Vault.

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

### Piste pour la gestion du départ ou du retrait d'un membre d'un groupe après l'initiation

Ce sujet sera abordé sérieusement qu'après avoir fini la comparaison entre RSA et ECDH.

Si on donne la même clé à tous les membres, peu importe la date à laquelle ils ont rejoint ou quitté, même si les messages qui ne les concernent pas ne leur sont pas envoyés, ils possèdent quand même la clé permettant de les déchiffrer. Une solution proposée pour ce problème est de créer une nouvelle conversation à chaque modification de la liste des membres du groupe et de regrouper ces "sous conversations" en un grand groupe. Du côté du frontend, les conversations d'un même groupe sont concaténées sans bordures, ce qui donne l'illusion d'avoir une conversation unique. Chaque utilisateur ne peut alors déchiffrer qu'uniquement les messages émis lorsqu'ils étaient membre du groupe. Chacun des membres ne verra donc pas forcément la même liste de messages, mais leur affichage n'en sera pas impacté.