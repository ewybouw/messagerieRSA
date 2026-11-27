export type RsaKeyPair = {
  publicKey: string
  privateKey: string
}

export type EcdhKeyPair = {
  publicKey: string
  privateKey: string
}

const RSA_PSS_MAX_SALT_LENGTH = 2048 / 8 - 32 - 2
const ECDH_AES_KEY_WRAP_INFO = new TextEncoder().encode(
  'messagerieRSA:ecdh-aes-key-wrap:v1',
)

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''

  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }

  return btoa(binary)
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const base64 = pem.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s/g, '')
  return base64ToArrayBuffer(base64)
}

function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64)
  return Uint8Array.from(binary, (character) => character.charCodeAt(0)).buffer
}

function asciiEscapedJson(value: object): string {
  const serialized = JSON.stringify(value)
  let escaped = ''

  for (let index = 0; index < serialized.length; index += 1) {
    const character = serialized.charAt(index)
    const code = serialized.charCodeAt(index)
    escaped +=
      code > 0x7f
        ? `\\u${code.toString(16).padStart(4, '0')}`
        : character
  }

  return escaped
}

function copyToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength)
  new Uint8Array(buffer).set(bytes)
  return buffer
}

function toPem(label: string, keyData: ArrayBuffer): string {
  const base64 = bytesToBase64(new Uint8Array(keyData))
  const lines = base64.match(/.{1,64}/g)?.join('\n') ?? ''

  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----`
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

async function deriveEcdhWrappingKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  salt: Uint8Array,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey },
    privateKey,
    256,
  )
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    sharedSecret,
    'HKDF',
    false,
    ['deriveKey'],
  )

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: copyToArrayBuffer(salt),
      info: copyToArrayBuffer(ECDH_AES_KEY_WRAP_INFO),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  )
}

export async function generateRsaKeyPair(): Promise<RsaKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  )

  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.exportKey('spki', keyPair.publicKey),
    crypto.subtle.exportKey('pkcs8', keyPair.privateKey),
  ])

  return {
    publicKey: toPem('PUBLIC KEY', publicKey),
    privateKey: toPem('PRIVATE KEY', privateKey),
  }
}

export async function generateEcdhKeyPair(): Promise<EcdhKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )
  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.exportKey('spki', keyPair.publicKey),
    crypto.subtle.exportKey('pkcs8', keyPair.privateKey),
  ])

  return {
    publicKey: toPem('PUBLIC KEY', publicKey),
    privateKey: toPem('PRIVATE KEY', privateKey),
  }
}

export async function encryptAesKey(
  aesKey: Uint8Array,
  publicKeyPem: string,
): Promise<string> {
  const publicKey = await crypto.subtle.importKey(
    'spki',
    pemToArrayBuffer(publicKeyPem),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  )
  const ciphertext = await crypto.subtle.encrypt(
    'RSA-OAEP',
    publicKey,
    copyToArrayBuffer(aesKey),
  )

  return bytesToBase64(new Uint8Array(ciphertext))
}

export async function encryptAesKeyWithEcdh(
  aesKey: Uint8Array,
  recipientPublicKeyPem: string,
): Promise<string> {
  if (aesKey.byteLength !== 32) {
    throw new Error('The conversation AES key must be 256 bits.')
  }

  const recipientPublicKey = await crypto.subtle.importKey(
    'spki',
    pemToArrayBuffer(recipientPublicKeyPem),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )
  const ephemeralKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )
  const ephemeralPublicKey = await crypto.subtle.exportKey(
    'spki',
    ephemeralKeyPair.publicKey,
  )
  const ephemeralPublicKeyPem = toPem('PUBLIC KEY', ephemeralPublicKey)
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const wrappingKey = await deriveEcdhWrappingKey(
    ephemeralKeyPair.privateKey,
    recipientPublicKey,
    salt,
    'encrypt',
  )
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: copyToArrayBuffer(nonce), tagLength: 128 },
    wrappingKey,
    copyToArrayBuffer(aesKey),
  )
  const envelope = {
    version: 1,
    ephemeralPublicKey: ephemeralPublicKeyPem,
    salt: bytesToBase64(salt),
    nonce: bytesToBase64(nonce),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  }

  return bytesToBase64(
    new TextEncoder().encode(JSON.stringify(envelope)),
  )
}

export async function decryptAesKey(
  encryptedAesKeyBase64: string,
  privateKeyPem: string,
): Promise<Uint8Array> {
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(privateKeyPem),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  )
  const aesKey = await crypto.subtle.decrypt(
    'RSA-OAEP',
    privateKey,
    base64ToArrayBuffer(encryptedAesKeyBase64),
  )

  return new Uint8Array(aesKey)
}

export async function decryptAesKeyWithEcdh(
  encryptedAesKeyBase64: string,
  recipientPrivateKeyPem: string,
): Promise<Uint8Array> {
  const envelopeBytes = base64ToArrayBuffer(encryptedAesKeyBase64)
  const envelopeValue: unknown = JSON.parse(
    new TextDecoder().decode(envelopeBytes),
  )
  if (
    !isRecord(envelopeValue) ||
    envelopeValue.version !== 1 ||
    typeof envelopeValue.ephemeralPublicKey !== 'string' ||
    typeof envelopeValue.salt !== 'string' ||
    typeof envelopeValue.nonce !== 'string' ||
    typeof envelopeValue.ciphertext !== 'string'
  ) {
    throw new Error('Invalid ECDH-wrapped AES key.')
  }

  const salt = new Uint8Array(base64ToArrayBuffer(envelopeValue.salt))
  const nonce = new Uint8Array(base64ToArrayBuffer(envelopeValue.nonce))
  const ciphertext = base64ToArrayBuffer(envelopeValue.ciphertext)
  if (salt.byteLength !== 16 || nonce.byteLength !== 12 || ciphertext.byteLength < 16) {
    throw new Error('Invalid ECDH-wrapped AES key.')
  }

  const recipientPrivateKey = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(recipientPrivateKeyPem),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  )
  const ephemeralPublicKey = await crypto.subtle.importKey(
    'spki',
    pemToArrayBuffer(envelopeValue.ephemeralPublicKey),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )
  const wrappingKey = await deriveEcdhWrappingKey(
    recipientPrivateKey,
    ephemeralPublicKey,
    salt,
    'decrypt',
  )
  const aesKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: copyToArrayBuffer(nonce), tagLength: 128 },
    wrappingKey,
    ciphertext,
  )
  if (aesKey.byteLength !== 32) {
    throw new Error('The unwrapped conversation AES key must be 256 bits.')
  }

  return new Uint8Array(aesKey)
}

export async function signAesKey(
  aesKey: Uint8Array,
  privateKeyPem: string,
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(privateKeyPem),
    { name: 'RSA-PSS', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const signature = await crypto.subtle.sign(
    { name: 'RSA-PSS', saltLength: RSA_PSS_MAX_SALT_LENGTH },
    privateKey,
    copyToArrayBuffer(aesKey),
  )

  return bytesToBase64(new Uint8Array(signature))
}

export async function encryptMessage(
  plaintext: string,
  aesKey: Uint8Array,
  convoNumber: number,
  sender: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    copyToArrayBuffer(aesKey),
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  )
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const encoder = new TextEncoder()
  const additionalData = encoder.encode(
    asciiEscapedJson({ convo_number: convoNumber, sender }),
  )
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: copyToArrayBuffer(nonce),
      additionalData: copyToArrayBuffer(additionalData),
      tagLength: 128,
    },
    key,
    copyToArrayBuffer(encoder.encode(plaintext)),
  )
  const encryptedMessage = new Uint8Array(nonce.byteLength + ciphertext.byteLength)
  encryptedMessage.set(nonce)
  encryptedMessage.set(new Uint8Array(ciphertext), nonce.byteLength)

  return bytesToBase64(encryptedMessage)
}

export async function decryptMessage(
  encryptedMessageBase64: string,
  aesKey: Uint8Array,
  convoNumber: number,
  sender: string,
): Promise<string> {
  const encryptedMessage = new Uint8Array(
    base64ToArrayBuffer(encryptedMessageBase64),
  )
  const nonceLength = 12
  const tagLength = 16
  if (encryptedMessage.byteLength < nonceLength + tagLength) {
    throw new Error('Encrypted message is too short to contain an AES-GCM tag.')
  }

  const key = await crypto.subtle.importKey(
    'raw',
    copyToArrayBuffer(aesKey),
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  )
  const additionalData = new TextEncoder().encode(
    asciiEscapedJson({ convo_number: convoNumber, sender }),
  )
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: copyToArrayBuffer(encryptedMessage.subarray(0, nonceLength)),
      additionalData: copyToArrayBuffer(additionalData),
      tagLength: 128,
    },
    key,
    copyToArrayBuffer(encryptedMessage.subarray(nonceLength)),
  )

  return new TextDecoder().decode(plaintext)
}

export function canonicalMessagePayload(
  convoNumber: number,
  sender: string,
  encryptedMessage: string,
  timestamp: string,
): string {
  return asciiEscapedJson({
    convo_number: convoNumber,
    message: encryptedMessage,
    sender,
    timestamp,
  })
}

export async function verifyAesKeySignature(
    aesKey: Uint8Array,
    signatureBase64: string,
    publicKeyPem: string,
): Promise<boolean> {
    const publicKey = await crypto.subtle.importKey(
        'spki',
        pemToArrayBuffer(publicKeyPem),
        { name: 'RSA-PSS', hash: 'SHA-256' },
        false,
        ['verify'],
    )
    const validSignature = await crypto.subtle.verify(
        { name: 'RSA-PSS', saltLength: RSA_PSS_MAX_SALT_LENGTH },
        publicKey,
        base64ToArrayBuffer(signatureBase64),
        copyToArrayBuffer(aesKey),
    )

    return validSignature
}

export async function signMessage(
  message: string,
  privateKeyPem: string,
): Promise<string> {
    const privateKey = await crypto.subtle.importKey(
        'pkcs8',
        pemToArrayBuffer(privateKeyPem),
        { name: 'RSA-PSS', hash: 'SHA-256' },
        false,
        ['sign'],
    )
    const signature = await crypto.subtle.sign(
        { name: 'RSA-PSS', saltLength: RSA_PSS_MAX_SALT_LENGTH },
        privateKey,
        copyToArrayBuffer(new TextEncoder().encode(message)),
    )

    return bytesToBase64(new Uint8Array(signature))
}

export async function verifyMessageSignature(
    message: string,
    signatureBase64: string,
    publicKeyPem: string,
): Promise<boolean> {
    const publicKey = await crypto.subtle.importKey(
      'spki',
      pemToArrayBuffer(publicKeyPem),
      { name: 'RSA-PSS', hash: 'SHA-256' },
      false,
      ['verify'],
    )

    return crypto.subtle.verify(
      { name: 'RSA-PSS', saltLength: RSA_PSS_MAX_SALT_LENGTH },
      publicKey,
      base64ToArrayBuffer(signatureBase64),
      copyToArrayBuffer(new TextEncoder().encode(message)),
    )
}