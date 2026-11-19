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
        setFeedback('Could not load the registered users.')
      })
  }, [])

  async function handleRegister() {
    const name = username.trim()
    if (!name) {
      setFeedback('Enter a username before registering.')
      return
    }

    try {
      try {
        await api.get(`/pki/key/${encodeURIComponent(name)}`)
        const existingPrivateKey = getStoredPrivateKey(name)
        if (existingPrivateKey) {
          localStorage.setItem(`privateKey:${name}`, existingPrivateKey)
          setFeedback(`User ${name} is already registered; existing keys were preserved.`)
        } else {
          setFeedback(
            `User ${name} is already registered, but this browser has no private key for it. Registering again would break access to existing conversations.`,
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
      setFeedback(`Registered ${name}.`)
    } catch (error) {
      console.error('Error registering:', error)
      setFeedback('Could not register this user.')
    }
  }

  async function handleSyncConvList() {
    const memberName = username.trim()
    if (!memberName) {
      setFeedback('Enter a username before syncing conversations.')
      return
    }

    try {
      const response = await api.get(
        `/msg/conversations/${encodeURIComponent(memberName)}`,
      )
      setConversations(response.data.conversations)
    } catch (error) {
      console.error('Error fetching conversations:', error)
      setFeedback("Could not load this user's conversations.")
    }
  }

  async function handleSyncConversation() {
    const memberName = username.trim()
    if (selectedConvNumber === '' || !memberName) {
      setFeedback('Select a conversation to sync.')
      return
    }
    const memberPrivateKey = getStoredPrivateKey(memberName)
    if (!memberPrivateKey) {
      setFeedback(
        'This browser has no private key for this user. The original key is required to access existing conversations.',
      )
      return
    }

    let failureMessage = 'Could not load this conversation.'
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
        'Could not decrypt this conversation key. The participant may have registered again after the conversation was created; if so, ask the initiator to create a new conversation.'
      const conversationAesKey = await decryptAesKey(
        conversation.encrypted_aes_key,
        memberPrivateKey,
      )
      const initiatorKeyResponse = await api.get(
        `/pki/key/${encodeURIComponent(conversation.initiator)}`,
      )
      failureMessage = 'Could not verify the conversation AES key signature.'
      const validSignature = await verifyAesKeySignature(
        conversationAesKey,
        conversation.signature,
        initiatorKeyResponse.data.pub_key,
      )
      if (!validSignature) {
        throw new Error('Conversation AES key signature is invalid.')
      }

      setAesKey(conversationAesKey)
      failureMessage = 'Could not verify or decrypt the conversation messages.'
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
          ? `Synced ${verifiedMessages.length} messages; ${invalidSignatureCount} signature(s) invalid.`
          : `Synced and verified ${verifiedMessages.length} messages.`,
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
      setFeedback('Enter your username before creating a conversation.')
      return
    }
    if (receivers.length === 0) {
      setFeedback('Select at least one other user.')
      return
    }
    const initiatorPrivateKey = getStoredPrivateKey(initiator)
    if (!initiatorPrivateKey) {
      setFeedback('Register this username in this browser before creating a conversation.')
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
      setFeedback(`Created conversation ${conversation.convo_number}.`)
    } catch (error) {
      console.error('Error creating conversation:', error)
      setFeedback('Could not create the conversation.')
    } finally {
      setIsCreatingConversation(false)
    }
  }

  async function handleSendMessage() {
    if (selectedConvNumber === '') {
      setFeedback('Select a conversation to send a message.')
      return
    }

    if (!messageToSend.trim()) {
      setFeedback('Enter a message to send.')
      return
    }

    if (!aesKey) {
      setFeedback('Failed to retrieve conversation key.')
      return
    }

    const sender = username.trim()
    const senderPrivateKey = getStoredPrivateKey(sender)
    if (!senderPrivateKey) {
      setFeedback('Register this username in this browser before sending.')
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
      setFeedback('Message sent successfully.')
    } catch (error) {
      console.error('Error sending message:', error)
      setFeedback('Could not send the message.')
    }
  }

  const availableUsers = users.filter((name) => name !== username.trim())

  return (
    <div className='flex min-h-screen flex-col items-center justify-center bg-gray-900 text-white'>
      <div className='flex flex-col rounded-lg bg-gray-800 p-8 shadow-md'>
        <p className='mb-4 text-2xl'>Messages</p>
        <input
          type='text'
          placeholder='Username'
          value={username}
          onChange={(event) => setUsername(event.target.value)}
          className='border border-gray-600 bg-gray-700 text-white placeholder:text-gray-500 focus:outline-none focus:ring-2 focus:ring-blue-500'
        />
        <button
          className='mt-4 rounded bg-green-500 px-4 py-2 hover:bg-green-600'
          onClick={handleRegister}
        >
          Register
        </button>
        <button
          className='mt-4 rounded bg-green-500 px-4 py-2 hover:bg-green-600'
          onClick={handleSyncConvList}
        >
          Sync Conversations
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
          <option value=''>Select a conversation</option>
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
          Sync Selected Conversation
        </button>

        <fieldset className='mt-6 rounded border border-gray-600 p-4'>
          <legend className='px-2'>Add users to the conversation</legend>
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
            <p>No other registered users are available.</p>
          )}
          {selectedReceivers.length > 0 && (
            <p className='mt-3'>
              Selected: {selectedReceivers.join(', ')}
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
          {isCreatingConversation ? 'Creating conversation...' : 'Create Conversation'}
        </button>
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
          Send Message
        </button>
        {syncedMessages.length > 0 && (
          <section className='mt-6 rounded border border-gray-600 p-4'>
            <h2 className='mb-3 text-lg'>Messages</h2>
            <ol className='flex flex-col gap-3'>
              {syncedMessages.map((syncedMessage) => (
                <li
                  key={syncedMessage.id}
                  className='rounded bg-gray-700 p-3'
                >
                  <p className='text-sm text-gray-300'>
                    {syncedMessage.sender} -{' '}
                    <time dateTime={syncedMessage.timestamp}>
                      {new Date(syncedMessage.timestamp).toLocaleString()}
                    </time>
                  </p>
                  {syncedMessage.signatureValid ? (
                    <>
                      <p className='mt-1'>{syncedMessage.plaintext}</p>
                      <p className='mt-1 text-sm text-green-300'>
                        Signature verified
                      </p>
                    </>
                  ) : (
                    <p className='mt-1 text-sm text-red-300'>
                      Invalid signature; message was not decrypted.
                    </p>
                  )}
                </li>
              ))}
            </ol>
          </section>
        )}
        {feedback && <p className='mt-4'>{feedback}</p>}
      </div>
    </div>
  )
}

export default App
