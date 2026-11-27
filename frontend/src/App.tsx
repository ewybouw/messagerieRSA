import { useEffect, useState } from 'react'
import { isAxiosError } from 'axios'
import { api } from './api'
import {
  canonicalMessagePayload,
  decryptAesKey,
  decryptMessage,
  encryptAesKey,
  encryptMessage,
  generateRsaKeyPair,
  signAesKey,
  signMessage,
  verifyAesKeySignature,
  verifyMessageSignature,
} from './crypto_utils'

type Conversation = {
  convo_number: number
  initiator: string
  members: string[]
}

type SyncedMessage = {
  id: number
  sender: string
  timestamp: string
  plaintext: string
  signatureValid: boolean
}

type EncryptedMessage = {
  id: number
  convo_number: number
  sender: string
  message: string
  timestamp: string
  signature: string
}

function getStoredPrivateKey(username: string): string {
  return (
    localStorage.getItem(`privateKey:${username}`) ??
    (localStorage.getItem('privateKeyOwner') === username
      ? localStorage.getItem('privateKey') ?? ''
      : '')
  )
}

function App() {
  const [username, setUsername] = useState('')
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [selectedConvNumber, setSelectedConvNumber] = useState<number | ''>('')
  const [users, setUsers] = useState<string[]>([])
  const [selectedReceivers, setSelectedReceivers] = useState<string[]>([])
  const [isCreatingConversation, setIsCreatingConversation] = useState(false)
  const [useEcdh, setUseEcdh] = useState(false)
  const [feedback, setFeedback] = useState('')
  const [messageToSend, setMessageToSend] = useState('')
  const [aesKey, setAesKey] = useState<Uint8Array | null>(null)
  const [syncedMessages, setSyncedMessages] = useState<SyncedMessage[]>([])

  useEffect(() => {
    api
      .get('/pki/users')
      .then((response) => {
        setUsers(response.data.users)
      })
      .catch((error) => {
        console.error('Error fetching users:', error)
        setFeedback('Impossible de charger la liste des utilisateurs inscrits.')
      })
  }, [])

  async function handleRegister() {
    const name = username.trim()
    if (!name) {
      setFeedback('Saisissez un nom d’utilisateur avant de vous inscrire.')
      return
    }

    try {
      try {
        await api.get(`/pki/key/${encodeURIComponent(name)}`)
        const existingPrivateKey = getStoredPrivateKey(name)
        if (existingPrivateKey) {
          localStorage.setItem(`privateKey:${name}`, existingPrivateKey)
          setFeedback(
            `L’utilisateur ${name} est déjà inscrit ; les clés existantes ont été conservées.`,
          )
        } else {
          setFeedback(
            `L’utilisateur ${name} est déjà inscrit, mais ce navigateur ne contient aucune clé privée pour ce compte. Une nouvelle inscription empêcherait l’accès aux conversations existantes.`,
          )
        }
        return
      } catch (error) {
        if (!isAxiosError(error) || error.response?.status !== 404) {
          throw error
        }
      }

      const keyPair = await generateRsaKeyPair()
      await api.post('/pki/register', {
        name,
        pub_key: keyPair.publicKey,
      })

      localStorage.setItem(`privateKey:${name}`, keyPair.privateKey)
      localStorage.setItem('privateKey', keyPair.privateKey)
      localStorage.setItem('privateKeyOwner', name)
      setUsers((currentUsers) =>
        currentUsers.includes(name) ? currentUsers : [...currentUsers, name],
      )
      setFeedback(`Inscription de ${name} réussie.`)
    } catch (error) {
      console.error('Error registering:', error)
      setFeedback('Impossible d’inscrire cet utilisateur.')
    }
  }

  async function handleSyncConvList() {
    const memberName = username.trim()
    if (!memberName) {
      setFeedback('Saisissez un nom d’utilisateur avant de synchroniser les conversations.')
      return
    }

    try {
      const response = await api.get(
        `/msg/conversations/${encodeURIComponent(memberName)}`,
      )
      setConversations(response.data.conversations)
    } catch (error) {
      console.error('Error fetching conversations:', error)
      setFeedback('Impossible de charger les conversations de cet utilisateur.')
    }
  }

  async function handleSyncConversation() {
    const memberName = username.trim()
    if (selectedConvNumber === '' || !memberName) {
      setFeedback('Sélectionnez une conversation à synchroniser.')
      return
    }
    const memberPrivateKey = getStoredPrivateKey(memberName)
    if (!memberPrivateKey) {
      setFeedback(
        'Ce navigateur ne contient aucune clé privée pour cet utilisateur. La clé d’origine est nécessaire pour accéder aux conversations existantes.',
      )
      return
    }

    let failureMessage = 'Impossible de charger cette conversation.'
    try {
      const [conversationResponse, messagesResponse] = await Promise.all([
        api.get(
          `/msg/conversation/${selectedConvNumber}/${encodeURIComponent(memberName)}`,
        ),
        api.get(
          `/msg/sync/${selectedConvNumber}/${encodeURIComponent(memberName)}`,
        ),
      ])
      const conversation = conversationResponse.data
      failureMessage =
        'Impossible de déchiffrer la clé de cette conversation. Le participant s’est peut-être réinscrit après sa création ; dans ce cas, demandez à l’initiateur d’en créer une nouvelle.'
      const conversationAesKey = await decryptAesKey(
        conversation.encrypted_aes_key,
        memberPrivateKey,
      )
      const initiatorKeyResponse = await api.get(
        `/pki/key/${encodeURIComponent(conversation.initiator)}`,
      )
      failureMessage = 'Impossible de vérifier la signature de la clé AES de la conversation.'
      const validSignature = await verifyAesKeySignature(
        conversationAesKey,
        conversation.signature,
        initiatorKeyResponse.data.pub_key,
      )
      if (!validSignature) {
        throw new Error('La signature de la clé AES de la conversation est invalide.')
      }

      setAesKey(conversationAesKey)
      failureMessage = 'Impossible de vérifier ou de déchiffrer les messages de la conversation.'
      const publicKeyCache = new Map<string, Promise<string>>()
      const getSenderPublicKey = (sender: string): Promise<string> => {
        let publicKeyRequest = publicKeyCache.get(sender)
        if (!publicKeyRequest) {
          publicKeyRequest = api
            .get(`/pki/key/${encodeURIComponent(sender)}`)
            .then((response) => response.data.pub_key as string)
          publicKeyCache.set(sender, publicKeyRequest)
        }
        return publicKeyRequest
      }
      const encryptedMessages: EncryptedMessage[] =
        messagesResponse.data.messages
      const verifiedMessages = await Promise.all(
        encryptedMessages.map(async (encryptedMessage) => {
          const senderPublicKey = await getSenderPublicKey(
            encryptedMessage.sender,
          )
          const timestampCandidates = new Set([
            encryptedMessage.timestamp,
            new Date(encryptedMessage.timestamp).toISOString(),
            new Date(encryptedMessage.timestamp)
              .toISOString()
              .replace(/Z$/, '+00:00'),
          ])
          let signatureValid = false
          for (const timestamp of timestampCandidates) {
            signatureValid = await verifyMessageSignature(
              canonicalMessagePayload(
                encryptedMessage.convo_number,
                encryptedMessage.sender,
                encryptedMessage.message,
                timestamp,
              ),
              encryptedMessage.signature,
              senderPublicKey,
            )
            if (signatureValid) {
              break
            }
          }

          return {
            id: encryptedMessage.id,
            sender: encryptedMessage.sender,
            timestamp: encryptedMessage.timestamp,
            plaintext: signatureValid
              ? await decryptMessage(
                  encryptedMessage.message,
                  conversationAesKey,
                  encryptedMessage.convo_number,
                  encryptedMessage.sender,
                )
              : '',
            signatureValid,
          }
        }),
      )
      setSyncedMessages(verifiedMessages)
      const invalidSignatureCount = verifiedMessages.filter(
        (syncedMessage) => !syncedMessage.signatureValid,
      ).length
      setFeedback(
        invalidSignatureCount
          ? `${verifiedMessages.length} message${verifiedMessages.length === 1 ? '' : 's'} synchronisé${verifiedMessages.length === 1 ? '' : 's'} ; ${invalidSignatureCount} signature${invalidSignatureCount === 1 ? '' : 's'} invalide${invalidSignatureCount === 1 ? '' : 's'}.`
          : `${verifiedMessages.length} message${verifiedMessages.length === 1 ? '' : 's'} synchronisé${verifiedMessages.length === 1 ? '' : 's'} et vérifié${verifiedMessages.length === 1 ? '' : 's'}.`,
      )
    } catch (error) {
      console.error('Error fetching conversation:', error)
      setFeedback(failureMessage)
    }
  }

  async function handleCreateConv() {
    const initiator = username.trim()
    const receivers = selectedReceivers.filter((name) => name !== initiator)

    if (!initiator) {
      setFeedback('Saisissez votre nom d’utilisateur avant de créer une conversation.')
      return
    }
    if (receivers.length === 0) {
      setFeedback('Sélectionnez au moins un autre utilisateur.')
      return
    }
    const initiatorPrivateKey = getStoredPrivateKey(initiator)
    if (!initiatorPrivateKey) {
      setFeedback('Inscrivez ce nom d’utilisateur dans ce navigateur avant de créer une conversation.')
      return
    }

    setIsCreatingConversation(true)
    setFeedback('')

    try {
      const members = [initiator, ...receivers]
      const publicKeys = await Promise.all(
        members.map(async (member) => {
          const response = await api.get(
            `/pki/key/${encodeURIComponent(member)}`,
          )
          return response.data.pub_key as string
        }),
      )
      const aesKey = crypto.getRandomValues(new Uint8Array(32))
      const encryptedAesKeys = await Promise.all(
        publicKeys.map((publicKey) => encryptAesKey(aesKey, publicKey)),
      )
      const signature = await signAesKey(aesKey, initiatorPrivateKey)
      const response = await api.post('/msg/new', {
        initiator,
        receivers,
        encrypted_aes_keys: encryptedAesKeys,
        signature,
      })
      const conversation: Conversation = {
        convo_number: response.data.convo_number,
        initiator,
        members: [...members].sort(),
      }

      setConversations((currentConversations) => [
        conversation,
        ...currentConversations.filter(
          (existing) => existing.convo_number !== conversation.convo_number,
        ),
      ])
      setSelectedConvNumber(conversation.convo_number)
      setAesKey(aesKey)
      setSelectedReceivers([])
      setFeedback(`Conversation ${conversation.convo_number} créée.`)
    } catch (error) {
      console.error('Error creating conversation:', error)
      setFeedback('Impossible de créer la conversation.')
    } finally {
      setIsCreatingConversation(false)
    }
  }

  async function handleSendMessage() {
    if (selectedConvNumber === '') {
      setFeedback('Sélectionnez une conversation pour envoyer un message.')
      return
    }

    if (!messageToSend.trim()) {
      setFeedback('Saisissez un message à envoyer.')
      return
    }

    if (!aesKey) {
      setFeedback('Impossible de récupérer la clé de la conversation.')
      return
    }

    const sender = username.trim()
    const senderPrivateKey = getStoredPrivateKey(sender)
    if (!senderPrivateKey) {
      setFeedback('Inscrivez ce nom d’utilisateur dans ce navigateur avant d’envoyer un message.')
      return
    }

    try {
      const encryptedMessage = await encryptMessage(
        messageToSend.trim(),
        aesKey,
        selectedConvNumber,
        sender,
      )
      const timestamp = new Date()
        .toISOString()
        .replace(/\.\d{3}Z$/, '+00:00')
      const signature = await signMessage(
        canonicalMessagePayload(
          selectedConvNumber,
          sender,
          encryptedMessage,
          timestamp,
        ),
        senderPrivateKey,
      )

      await api.post('/msg/send', {
        convo_number: selectedConvNumber,
        sender,
        message: encryptedMessage,
        signature,
        timestamp,
      })
      setMessageToSend('')
      setFeedback('Message envoyé avec succès.')
    } catch (error) {
      console.error('Error sending message:', error)
      setFeedback('Impossible d’envoyer le message.')
    }

    handleSyncConversation()
  }

  const availableUsers = users.filter((name) => name !== username.trim())

  return (
    <div className='flex min-h-screen justify-center bg-gray-900 p-4 text-white sm:p-8'>
      <div className='grid w-full max-w-6xl grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]'>
        <div className='flex flex-col rounded-lg bg-gray-800 p-8 shadow-md'>
        <p className='mb-4 text-2xl'>Options</p>
        <input
          type='text'
          placeholder='Nom d’utilisateur'
          value={username}
          onChange={(event) => setUsername(event.target.value)}
          className='border border-gray-600 bg-gray-700 text-white placeholder:text-gray-500 focus:outline-none focus:ring-2 focus:ring-blue-500'
        />
        <button
          className='mt-4 rounded bg-green-500 px-4 py-2 hover:bg-green-600'
          onClick={handleRegister}
        >
          S’inscrire
        </button>
        <button
          className='mt-4 rounded bg-green-500 px-4 py-2 hover:bg-green-600'
          onClick={handleSyncConvList}
        >
          Synchroniser les conversations
        </button>
        <select
          value={selectedConvNumber}
          onChange={(event) => {
            setSelectedConvNumber(
              event.target.value ? Number(event.target.value) : '',
            )
            setAesKey(null)
            setSyncedMessages([])
          }}
          className='mt-4 border border-gray-600 bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500'
        >
          <option value=''>Sélectionner une conversation</option>
          {conversations.map((conversation) => (
            <option
              key={conversation.convo_number}
              value={conversation.convo_number}
            >
              #{conversation.convo_number}: {conversation.members.join(', ')}
            </option>
          ))}
        </select>
        <button
          className='mt-4 rounded bg-green-500 px-4 py-2 hover:bg-green-600 disabled:cursor-not-allowed disabled:opacity-50'
          onClick={handleSyncConversation}
          disabled={selectedConvNumber === ''}
        >
          Synchroniser la conversation sélectionnée
        </button>

        <fieldset className='mt-6 rounded border border-gray-600 p-4'>
          <legend className='px-2'>Ajouter des utilisateurs à la conversation</legend>
          {availableUsers.length > 0 ? (
            <div className='flex flex-col gap-2'>
              {availableUsers.map((name) => (
                <label key={name} className='flex items-center gap-2'>
                  <input
                    type='checkbox'
                    checked={selectedReceivers.includes(name)}
                    onChange={(event) => {
                      setSelectedReceivers((currentReceivers) =>
                        event.target.checked
                          ? [...currentReceivers, name]
                          : currentReceivers.filter(
                              (receiver) => receiver !== name,
                            ),
                      )
                    }}
                  />
                  {name}
                </label>
              ))}
            </div>
          ) : (
            <p>Aucun autre utilisateur inscrit n’est disponible.</p>
          )}
          {selectedReceivers.length > 0 && (
            <p className='mt-3'>
              Utilisateurs sélectionnés : {selectedReceivers.join(', ')}
            </p>
          )}
        </fieldset>
        <button
          className='mt-4 rounded bg-blue-500 px-4 py-2 hover:bg-blue-600 disabled:cursor-not-allowed disabled:opacity-50'
          onClick={handleCreateConv}
          disabled={
            isCreatingConversation ||
            selectedReceivers.filter((name) => name !== username.trim())
              .length === 0
          }
        >
          {isCreatingConversation ? 'Création de la conversation...' : 'Créer la conversation'}
        </button>
        <label className='mt-4 flex items-center gap-2'>
          <input
            type='checkbox'
            checked={useEcdh}
            onChange={(event) => setUseEcdh(event.target.checked)}
          />
          Utiliser ECDH au lieu de RSA
        </label>
        <input
          type='text'
          placeholder='Message'
          value={messageToSend}
          onChange={(event) => setMessageToSend(event.target.value)}
          className='mt-4 border border-gray-600 bg-gray-700 text-white placeholder:text-gray-500 focus:outline-none focus:ring-2 focus:ring-blue-500'
        />
        <button
          className='mt-4 rounded bg-purple-500 px-4 py-2 hover:bg-purple-600 disabled:cursor-not-allowed disabled:opacity-50'
          onClick={handleSendMessage}
          disabled={selectedConvNumber === '' || !aesKey}
        >
          Envoyer le message
        </button>
        {feedback && <p className='mt-4'>{feedback}</p>}
        </div>
        <section className='min-h-96 rounded-lg border border-gray-600 bg-gray-800 p-6 shadow-md'>
          <h2 className='mb-4 text-xl'>Messages de la conversation</h2>
          {syncedMessages.length > 0 ? (
            <ol className='flex flex-col gap-3'>
              {syncedMessages.map((syncedMessage) => (
                <li
                  key={syncedMessage.id}
                  className='rounded bg-gray-700 p-3'
                >
                  <p className='text-sm text-gray-300'>
                    {syncedMessage.sender} -{' '}
                    <time dateTime={syncedMessage.timestamp}>
                      {new Date(syncedMessage.timestamp).toLocaleString('fr-CA')}
                    </time>
                  </p>
                  {syncedMessage.signatureValid ? (
                    <>
                      <p className='mt-1'>{syncedMessage.plaintext}</p>
                      <p className='mt-1 text-sm text-green-300'>
                        Signature vérifiée
                      </p>
                    </>
                  ) : (
                    <p className='mt-1 text-sm text-red-300'>
                      Signature invalide ; le message n’a pas été déchiffré.
                    </p>
                  )}
                </li>
              ))}
            </ol>
          ) : (
            <p className='text-gray-400'>Synchronisez une conversation pour afficher ses messages.</p>
          )}
        </section>
      </div>
    </div>
  )
}

export default App
