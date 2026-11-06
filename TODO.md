# PKI
- pki_router (/pki)
    - POST /register (name, pub_key) -> entre dans la db (table pub_keys)
    - GET /key/{name} -> renvoie pub_key de name depuis la db (le serveur doit signer le message)
      avec une signature RSA-PSS/SHA-256 du JSON canonique {"name": name, "pub_key": pub_key};
      la réponse inclut ce message, sa signature et la clé publique du serveur en PEM.

# MSG
- msg_router (/msg)
    - POST /new (packet (sender, receiver, crypted_aes_key, sign)) -> enregistre (sender, reciever) dans la db (table conversations)
    - GET /conversation/{sender}/{receiver} -> renvoie la cle AES chiffree et sa signature
    - POST /send (packet (sender, receiver, message, timestamp)) -> enregistre le message chiffre AES-GCM dans la db (table messages)
    - GET /sync/{receiver_name} -> renvoie (sender, receiver, message chiffre, timestamp) dans l'ordre des timestamp

# Pistes
- compte avec mdp et token d'authentification
- Double ratchet
- Comment et où stocker les clés
- Conversations de groupe (concaténation de sous-conversations à chaque départ/arrivée d'un membre)
- ECDH
- Suivi des métriques
- Récupération de la conv (peut-être pas compatible avec double ratchet)