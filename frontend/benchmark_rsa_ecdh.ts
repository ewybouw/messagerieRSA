import {
  decryptAesKey,
  encryptAesKey,
  generateRsaKeyPair,
  signAesKey,
  verifyAesKeySignature,
} from './src/crypto_utils.ts'

///////////MACROS////////////
const ITERATIONS = 100
const MEMBER_COUNT = 2
////////////////////////////

type BenchmarkStats = {
  min: number
  max: number
  mean: number
  median: number
  p95: number 
  ecartType: number
  total: number
}

//Calculs des statistiques pour un tableau d'échantillons de temps d'exécution
function computeStats(samples: number[]): BenchmarkStats {
  if (samples.length === 0) {
    throw new Error('Aucun échantillon fourni pour calculer les statistiques.')
  }

  const sorted = [...samples].sort((a, b) => a - b)
  const count = sorted.length
  const total = sorted.reduce((acc, value) => acc + value, 0)
  const mean = total / count
  const mid = Math.floor(count / 2)
  const median =
    count % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
  const p95Index = Math.min(count - 1, Math.ceil(count * 0.95) - 1)
  const p95 = sorted[p95Index]
  const variance =
    sorted.reduce((acc, value) => acc + (value - mean) ** 2, 0) / count
  const ecartType = Math.sqrt(variance)

  return {
    min: sorted[0],
    max: sorted[count - 1],
    mean,
    median,
    p95,
    ecartType,
    total,
  }
}

//Formatage des statistiques pour l'affichage
function formatStats(stats: BenchmarkStats) {
  return {
    'min (ms)': Number(stats.min.toFixed(3)),
    'max (ms)': Number(stats.max.toFixed(3)),
    'mean (ms)': Number(stats.mean.toFixed(3)),
    'median (ms)': Number(stats.median.toFixed(3)),
    'p95 (ms)': Number(stats.p95.toFixed(3)),
    'écart-type (ms)': Number(stats.ecartType.toFixed(3)),
    'total (ms)': Number(stats.total.toFixed(3)),
  }
}

async function runRsaBenchmark(): Promise<void> {
  
  // Génération des paires de clés RSA pour chaque membre
  const keyPairs = await Promise.all(
    Array.from({ length: MEMBER_COUNT }, () => generateRsaKeyPair()),
  )
  const initiatorPublicKey = keyPairs[0].publicKey
  const initiatorPrivateKey = keyPairs[0].privateKey
  const receiverIndex = MEMBER_COUNT > 1 ? 1 : 0
  const receiverPrivateKey = keyPairs[receiverIndex].privateKey
  const publicKeys = keyPairs.map((keyPair) => keyPair.publicKey)

  // Tableau des mesures temps côté création (chiffrement RSA-OAEP, signature RSA-PSS et cumulé)
  const encryptTimes: number[] = []
  const signTimes: number[] = []
  const totalRsaCreateTimes: number[] = []

  // Tableau des Mesures temps côté réception (déchiffrement RSA-OAEP + vérification RSA-PSS)
  const decryptTimes: number[] = []
  const verifyTimes: number[] = []
  const totalRsaReceiveTimes: number[] = []

  for (let i = 0; i < ITERATIONS; i += 1) {
    const aesKey = crypto.getRandomValues(new Uint8Array(32))

    // Mesure du temps de chiffrement RSA-OAEP 
    const encryptStart = performance.now()
    const encryptedAesKeys = await Promise.all(
      publicKeys.map((publicKey) => encryptAesKey(aesKey, publicKey)),
    )
    const encryptDuration = performance.now() - encryptStart

    // Mesure du temps de signature RSA-PSS
    const signStart = performance.now()
    const signature = await signAesKey(aesKey, initiatorPrivateKey)
    const signDuration = performance.now() - signStart

    // Mesure du temps de déchiffrement RSA-OAEP
    const decryptStart = performance.now()
    const decryptedAesKey = await decryptAesKey(
      encryptedAesKeys[receiverIndex],
      receiverPrivateKey,
    )
    const decryptDuration = performance.now() - decryptStart

    // Mesure du temps de vérification RSA-PSS
    const verifyStart = performance.now()
    const isValid = await verifyAesKeySignature(
      decryptedAesKey,
      signature,
      initiatorPublicKey,
    )
    const verifyDuration = performance.now() - verifyStart

    if (!isValid) {
      throw new Error(`Signature RSA invalide à l'itération ${i + 1}.`)
    }

    encryptTimes.push(encryptDuration)
    signTimes.push(signDuration)
    totalRsaCreateTimes.push(encryptDuration + signDuration)
    decryptTimes.push(decryptDuration)
    verifyTimes.push(verifyDuration)
    totalRsaReceiveTimes.push(decryptDuration + verifyDuration)
  }

  console.log(
    `Benchmark RSA (${ITERATIONS} itérations, ${MEMBER_COUNT} membres) :`,
  )
  console.table({
    'Chiffrement RSA-OAEP': formatStats(computeStats(encryptTimes)),
    'Signature RSA-PSS': formatStats(computeStats(signTimes)),
    'Temps total création': formatStats(computeStats(totalRsaCreateTimes)),
    'Déchiffrement RSA-OAEP': formatStats(computeStats(decryptTimes)),
    'Vérification RSA-PSS': formatStats(computeStats(verifyTimes)),
    'Temps total réception': formatStats(computeStats(totalRsaReceiveTimes)),
  })
}

runRsaBenchmark().catch((error) => {
  console.error('Erreur lors du benchmark RSA :', error)
  throw error
})
