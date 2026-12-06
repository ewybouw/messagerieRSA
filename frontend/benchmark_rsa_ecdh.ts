import { writeFile } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  decryptAesKeyWithEcdh,
  decryptAesKey,
  encryptAesKeyWithEcdh,
  encryptAesKey,
  generateEcdhKeyPair,
  generateRsaKeyPair,
  signAesKey,
  verifyAesKeySignature,
} from './src/crypto_utils.ts'

///////////MACROS////////////
const ITERATIONS = 1000
const MEMBER_COUNT = 5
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

type BenchmarkResults = {
  encryption: BenchmarkStats
  signing: BenchmarkStats
  creationTotal: BenchmarkStats
  decryption: BenchmarkStats
  verification: BenchmarkStats
  receptionTotal: BenchmarkStats
}

type ChartRow = {
  label: string
  rsa: number
  ecdh: number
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

async function runRsaBenchmark(): Promise<BenchmarkResults> {
  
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

  return {
    encryption: computeStats(encryptTimes),
    signing: computeStats(signTimes),
    creationTotal: computeStats(totalRsaCreateTimes),
    decryption: computeStats(decryptTimes),
    verification: computeStats(verifyTimes),
    receptionTotal: computeStats(totalRsaReceiveTimes),
  }
}

async function runEcdhBenchmark(): Promise<BenchmarkResults> {
  const keyPairs = await Promise.all(
    Array.from({ length: MEMBER_COUNT }, () => generateEcdhKeyPair()),
  )
  const rsaKeyPair = await generateRsaKeyPair()
  const initiatorPrivateKey = rsaKeyPair.privateKey
  const initiatorPublicKey = rsaKeyPair.publicKey
  const receiverIndex = MEMBER_COUNT > 1 ? 1 : 0
  const receiverPrivateKey = keyPairs[receiverIndex].privateKey
  const publicKeys = keyPairs.map((keyPair) => keyPair.publicKey)

  const encryptTimes: number[] = []
  const signTimes: number[] = []
  const totalEcdhCreateTimes: number[] = []
  const decryptTimes: number[] = []
  const verifyTimes: number[] = []
  const totalEcdhReceiveTimes: number[] = []

  for (let i = 0; i < ITERATIONS; i += 1) {
    const aesKey = crypto.getRandomValues(new Uint8Array(32))

    const encryptStart = performance.now()
    const encryptedAesKeys = await Promise.all(
      publicKeys.map((publicKey) =>
        encryptAesKeyWithEcdh(aesKey, publicKey),
      ),
    )
    const encryptDuration = performance.now() - encryptStart

    const signStart = performance.now()
    const signature = await signAesKey(aesKey, initiatorPrivateKey)
    const signDuration = performance.now() - signStart

    const decryptStart = performance.now()
    const decryptedAesKey = await decryptAesKeyWithEcdh(
      encryptedAesKeys[receiverIndex],
      receiverPrivateKey,
    )
    const decryptDuration = performance.now() - decryptStart

    const verifyStart = performance.now()
    const isValid = await verifyAesKeySignature(
      decryptedAesKey,
      signature,
      initiatorPublicKey,
    )
    const verifyDuration = performance.now() - verifyStart

    if (!isValid) {
      throw new Error(`Signature RSA invalide à l'itération ECDH ${i + 1}.`)
    }

    encryptTimes.push(encryptDuration)
    signTimes.push(signDuration)
    totalEcdhCreateTimes.push(encryptDuration + signDuration)
    decryptTimes.push(decryptDuration)
    verifyTimes.push(verifyDuration)
    totalEcdhReceiveTimes.push(decryptDuration + verifyDuration)
  }

  console.log(
    `Benchmark ECDH (${ITERATIONS} itérations, ${MEMBER_COUNT} membres) :`,
  )
  console.table({
    'Chiffrement ECDH + AES-GCM': formatStats(computeStats(encryptTimes)),
    'Signature RSA-PSS': formatStats(computeStats(signTimes)),
    'Temps total création': formatStats(computeStats(totalEcdhCreateTimes)),
    'Déchiffrement ECDH + AES-GCM': formatStats(computeStats(decryptTimes)),
    'Vérification RSA-PSS': formatStats(computeStats(verifyTimes)),
    'Temps total réception': formatStats(computeStats(totalEcdhReceiveTimes)),
  })

  return {
    encryption: computeStats(encryptTimes),
    signing: computeStats(signTimes),
    creationTotal: computeStats(totalEcdhCreateTimes),
    decryption: computeStats(decryptTimes),
    verification: computeStats(verifyTimes),
    receptionTotal: computeStats(totalEcdhReceiveTimes),
  }
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function createComparisonChart(title: string, rows: ChartRow[]): string {
  const width = 900
  const rowHeight = 62
  const chartTop = 118
  const chartHeight = rows.length * rowHeight
  const height = chartTop + chartHeight + 34
  const labelX = 28
  const barStartX = 250
  const barMaxWidth = 490
  const maxValue = Math.max(...rows.flatMap((row) => [row.rsa, row.ecdh]))
  const scale = barMaxWidth / maxValue
  const colors = { rsa: '#2563eb', ecdh: '#16a34a' }

  const rowMarkup = rows
    .map((row, index) => {
      const y = chartTop + index * rowHeight
      const rsaWidth = row.rsa * scale
      const ecdhWidth = row.ecdh * scale

      return `
        <text x="${labelX}" y="${y + 22}" class="label">${escapeXml(row.label)}</text>
        <rect x="${barStartX}" y="${y + 4}" width="${rsaWidth}" height="18" rx="4" fill="${colors.rsa}" />
        <text x="${barStartX + rsaWidth + 8}" y="${y + 18}" class="value">${row.rsa.toFixed(3)} ms</text>
        <rect x="${barStartX}" y="${y + 30}" width="${ecdhWidth}" height="18" rx="4" fill="${colors.ecdh}" />
        <text x="${barStartX + ecdhWidth + 8}" y="${y + 44}" class="value">${row.ecdh.toFixed(3)} ms</text>
      `
    })
    .join('')

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title description">
  <title id="title">${escapeXml(title)}</title>
  <desc id="description">Comparison of average RSA and ECDH benchmark times across ${ITERATIONS} iterations, with ${MEMBER_COUNT} members.</desc>
  <style>
    text { font-family: Arial, sans-serif; fill: #1f2937; }
    .title { font-size: 23px; font-weight: 700; }
    .subtitle, .legend { font-size: 13px; fill: #4b5563; }
    .label { font-size: 14px; }
    .value { font-size: 12px; }
  </style>
  <rect width="100%" height="100%" fill="#ffffff" />
  <text x="28" y="38" class="title">${escapeXml(title)}</text>
  <text x="28" y="62" class="subtitle">Mean time per operation, ${ITERATIONS} iterations (${MEMBER_COUNT} members)</text>
  <rect x="28" y="82" width="13" height="13" rx="3" fill="${colors.rsa}" />
  <text x="48" y="93" class="legend">RSA</text>
  <rect x="100" y="82" width="13" height="13" rx="3" fill="${colors.ecdh}" />
  <text x="120" y="93" class="legend">ECDH</text>
  ${rowMarkup}
</svg>
`
}

async function writeComparisonCharts(
  rsaResults: BenchmarkResults,
  ecdhResults: BenchmarkResults,
): Promise<void> {
  const outputDirectory = dirname(fileURLToPath(import.meta.url))
  const charts = [
    {
      filename: 'rsa-ecdh-creation.svg',
      title: 'RSA vs ECDH — conversation creation',
      rows: [
        {
          label: 'Key encryption',
          rsa: rsaResults.encryption.mean,
          ecdh: ecdhResults.encryption.mean,
        },
        {
          label: 'AES key signature',
          rsa: rsaResults.signing.mean,
          ecdh: ecdhResults.signing.mean,
        },
        {
          label: 'Total creation time',
          rsa: rsaResults.creationTotal.mean,
          ecdh: ecdhResults.creationTotal.mean,
        },
      ],
    },
    {
      filename: 'rsa-ecdh-reception.svg',
      title: 'RSA vs ECDH — conversation reception',
      rows: [
        {
          label: 'Key decryption',
          rsa: rsaResults.decryption.mean,
          ecdh: ecdhResults.decryption.mean,
        },
        {
          label: 'AES key verification',
          rsa: rsaResults.verification.mean,
          ecdh: ecdhResults.verification.mean,
        },
        {
          label: 'Total reception time',
          rsa: rsaResults.receptionTotal.mean,
          ecdh: ecdhResults.receptionTotal.mean,
        },
      ],
    },
  ]

  await Promise.all(
    charts.map(({ filename, title, rows }) =>
      writeFile(
        resolve(outputDirectory, filename),
        createComparisonChart(title, rows),
        'utf8',
      ),
    ),
  )

  console.log('Comparison charts saved:')
  for (const { filename } of charts) {
    console.log(`  ${resolve(outputDirectory, filename)}`)
  }
}

async function runBenchmarks(): Promise<void> {
  const rsaResults = await runRsaBenchmark()
  const ecdhResults = await runEcdhBenchmark()
  await writeComparisonCharts(rsaResults, ecdhResults)
}

runBenchmarks().catch((error) => {
  console.error('Erreur lors du benchmark RSA/ECDH :', error)
  throw error
})
