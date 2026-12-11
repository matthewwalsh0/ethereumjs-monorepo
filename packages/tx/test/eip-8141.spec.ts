import { Common, Hardfork, Mainnet, createCustomCommon } from '@ethereumjs/common'
import { RLP } from '@ethereumjs/rlp'
import {
  bigIntToUnpaddedBytes,
  bytesToHex,
  concatBytes,
  createAddressFromPrivateKey,
  hexToBytes,
  setLengthLeft,
} from '@ethereumjs/util'
import { p256 } from '@noble/curves/nist.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { assert, describe, it } from 'vitest'

import {
  EXPIRY_VERIFIER,
  FrameFlags,
  FrameMode,
  LEANSPHINCS_VERIFIER,
  MLDSA44_VERIFIER,
  P256_VERIFIER,
  SECP256K1_VERIFIER,
  SLHDSA_VERIFIER,
  TransactionType,
  createFrame8141Tx,
  createFrame8141TxFromBytesArray,
  createFrame8141TxFromRLP,
  createProofFrame,
  createTx,
  createTxFromRLP,
  getProtocolVerifierGas,
  isFrame8141Tx,
} from '../src/index.ts'

import type { PrefixedHexString } from '@ethereumjs/util'
import type { TxData, TxValuesArray } from '../src/8141/tx.ts'
import type { FrameData } from '../src/types.ts'

const common = createCustomCommon({ chainId: 1337 }, Mainnet, {
  hardfork: Hardfork.Prague,
  eips: [8141],
})

const PRIVATE_KEY = hexToBytes(`0x${'46'.repeat(32)}`)
const SENDER = createAddressFromPrivateKey(PRIVATE_KEY)
const TRANSFER_DATA: PrefixedHexString = `0xa9059cbb${'00'.repeat(31)}ff`

/**
 * Known-answer vectors produced by the geth devnet branch (`core/types`
 * FrameTx: MarshalBinary, sigHash, Hash, FrameTxIntrinsicGas,
 * FrameTxFloorGas, FrameTxMaxGas).
 */
const GETH_SECP256K1 = {
  unsignedRaw:
    '0x06f90144820539c007949d8a62f656a8d1615c1294fd71e9cfb3e4855a4ff90118f8a003809400000000000000000000000000000000000081a1c4820c1c8080b8810000000000000000000000009d8a62f656a8d1615c1294fd71e9cfb3e4855a4f00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ca010380c482c350808080f8480280941111111111111111111111111111111111111111c8830186a083030d408203e8a4a9059cbb00000000000000000000000000000000000000000000000000000000000000ffe08080942222222222222222222222222222222222222222c48252088080820011cd87038d7ea4c68000843b9aca00c0',
  unsignedHash: '0xc756c046ba530ee5843f106648760e7ac4c166efefb2bd72d5d1e5987cd85cc4',
  signedRaw:
    '0x06f90144820539c007949d8a62f656a8d1615c1294fd71e9cfb3e4855a4ff90118f8a003809400000000000000000000000000000000000081a1c4820c1c8080b8810000000000000000000000009d8a62f656a8d1615c1294fd71e9cfb3e4855a4f0000000000000000000000000000000000000000000000000000000000000000001aa3b3d41be53bf55902aa818a45edc3ad10e8dbe1eda36812b206bd297e239309269eaff34179ff741bc6c7deeb85deb59f381983a88ea495b83cec6a899efeca010380c482c350808080f8480280941111111111111111111111111111111111111111c8830186a083030d408203e8a4a9059cbb00000000000000000000000000000000000000000000000000000000000000ffe08080942222222222222222222222222222222222222222c48252088080820011cd87038d7ea4c68000843b9aca00c0',
  signedHash: '0xd4ea25a10047fe5e74a9ca1adb0e8991f505c61a16144ac75abfae53c6a4ed33',
  sigHash: '0x9761da65b34a5b6dcb115053ffb96cfe6cdf88faff21d68be9b66d08c9830de8',
  intrinsicGas: BigInt(21660),
  floorGas: BigInt(30588),
  maxGas: BigInt(395760),
}

const GETH_CONTRACT = {
  raw: '0x06f8b6820539c080949d8a62f656a8d1615c1294fd71e9cfb3e4855a4ff875f86403809400000000000000000000000000000000000081a5c48275948080b8450000000000000000000000000000000000000000000000000000000000010203abababababababababababababababababababababababababababababababab0001020300ce010380c482c350808084634b01e8c20580e1a00100000000000000000000000000000000000000000000000000000000000001',
  sigHash: '0x95d8cedc8a7966ab73b8c32d9b4a5418b69a77298092bdbdb4b492eb78fa82b8',
  hash: '0xc44dcf4ae1401c882009432a7e5565f7c5dfc0d5006fd5f092fd80130cd60fd1',
  intrinsicGas: BigInt(13770),
  floorGas: BigInt(17622),
  maxGas: BigInt(93870),
}

function getFrames(proof: Uint8Array | number = 65): FrameData[] {
  return [
    createProofFrame({ verifier: SECP256K1_VERIFIER, key: SENDER.bytes, proof }),
    { mode: FrameMode.Verify, flags: FrameFlags.ApproveExecutionAndPayment, gasLimit: 50000 },
    {
      mode: FrameMode.Sender,
      target: `0x${'11'.repeat(20)}`,
      gasLimit: 100000,
      stateGasLimit: 200000,
      value: 1000,
      data: TRANSFER_DATA,
    },
    { mode: FrameMode.Default, target: `0x${'22'.repeat(20)}`, gasLimit: 21000, data: '0x0011' },
  ]
}

function getTxData(overrides: Partial<TxData> = {}): TxData {
  return {
    chainId: 1337,
    nonce: 7,
    sender: SENDER,
    frames: getFrames(),
    maxFee: BigInt('1000000000000000'),
    maxPriorityFeePerGas: 1000000000,
    ...overrides,
  }
}

function signSecp256k1(hash: Uint8Array) {
  // The recovered format is `recovery || r || s`, matching `v || r || s`
  return secp256k1.sign(hash, PRIVATE_KEY, { format: 'recovered', prehash: false })
}

describe('[Frame8141Tx]', () => {
  it('requires EIP-8141 on the common', () => {
    assert.throws(
      () =>
        createFrame8141Tx(getTxData(), {
          common: new Common({ chain: Mainnet, hardfork: Hardfork.Prague }),
        }),
      'EIP-8141 not enabled on Common',
    )
  })

  it('builds, signs and matches the geth secp256k1 vector', () => {
    const unsigned = createFrame8141Tx(getTxData(), { common })

    assert.strictEqual(unsigned.type, TransactionType.FrameEIP8141)
    assert.strictEqual(bytesToHex(unsigned.serialize()), GETH_SECP256K1.unsignedRaw)
    assert.strictEqual(bytesToHex(unsigned.sigHash()), GETH_SECP256K1.sigHash)
    assert.strictEqual(bytesToHex(unsigned.hash()), GETH_SECP256K1.unsignedHash)
    assert.strictEqual(unsigned.getIntrinsicGas(), GETH_SECP256K1.intrinsicGas)
    assert.strictEqual(unsigned.getFloorGas(), GETH_SECP256K1.floorGas)
    assert.strictEqual(unsigned.getMaxGas(), GETH_SECP256K1.maxGas)
    assert.strictEqual(unsigned.gasLimit, GETH_SECP256K1.maxGas)
    assert.isFalse(unsigned.isSigned())
    assert.isFalse(unsigned.verifySignature())

    const signed = unsigned.withProofs([signSecp256k1(unsigned.sigHash())])

    assert.strictEqual(bytesToHex(signed.serialize()), GETH_SECP256K1.signedRaw)
    assert.strictEqual(bytesToHex(signed.sigHash()), GETH_SECP256K1.sigHash)
    assert.strictEqual(bytesToHex(signed.hash()), GETH_SECP256K1.signedHash)
    assert.isTrue(signed.isSigned())
    assert.isTrue(signed.verifySignature(), signed.getValidationErrors().join(', '))
  })

  it('matches the geth contract verifier vector with an explicit msg and a blob', () => {
    const tx = createFrame8141Tx(
      {
        nonce: 0,
        sender: SENDER,
        frames: [
          {
            mode: FrameMode.Proof,
            target: SLHDSA_VERIFIER,
            gasLimit: 30100,
            data: `0x${'00'.repeat(29)}010203${'ab'.repeat(32)}0001020300`,
          },
          {
            mode: FrameMode.Verify,
            flags: FrameFlags.ApproveExecutionAndPayment,
            gasLimit: 50000,
            data: '0x634b01e8',
          },
        ],
        maxFee: 5,
        blobVersionedHashes: [`0x01${'00'.repeat(30)}01`],
      },
      { common },
    )

    assert.strictEqual(bytesToHex(tx.serialize()), GETH_CONTRACT.raw)
    assert.strictEqual(bytesToHex(tx.sigHash()), GETH_CONTRACT.sigHash)
    assert.strictEqual(bytesToHex(tx.hash()), GETH_CONTRACT.hash)
    assert.strictEqual(tx.getIntrinsicGas(), GETH_CONTRACT.intrinsicGas)
    assert.strictEqual(tx.getFloorGas(), GETH_CONTRACT.floorGas)
    assert.strictEqual(tx.getMaxGas(), GETH_CONTRACT.maxGas)

    const [claim] = tx.getClaims()
    assert.deepEqual(claim.msg, hexToBytes(`0x${'ab'.repeat(32)}`))
    assert.deepEqual(claim.proof, hexToBytes('0x0001020300'))
  })

  it('round-trips through RLP, the factory and JSON', () => {
    const tx = createFrame8141Tx(getTxData(), { common })
    const serialized = tx.serialize()
    const fromRLP = createFrame8141TxFromRLP(serialized, { common })
    const fromFactory = createTxFromRLP(serialized, { common })
    const fromCreateTx = createTx(
      { ...getTxData(), type: TransactionType.FrameEIP8141 },
      { common },
    )

    assert.isTrue(isFrame8141Tx(fromFactory))
    assert.isTrue(isFrame8141Tx(fromCreateTx))
    assert.deepEqual(fromRLP.serialize(), serialized)
    assert.deepEqual(fromFactory.hash(), tx.hash())
    assert.deepEqual(fromCreateTx.serialize(), serialized)

    const json = tx.toJSON()
    assert.strictEqual(json.type, '0x6')
    assert.strictEqual(json.sender, SENDER.toString())
    assert.strictEqual(json.maxFee, '0x38d7ea4c68000')
    assert.strictEqual(json.maxPriorityFeePerGas, '0x3b9aca00')
    assert.isUndefined(json.maxFeePerGas)
    assert.deepEqual(Object.keys(json.frames![2]), [
      'mode',
      'flags',
      'target',
      'gasLimit',
      'stateGasLimit',
      'value',
      'data',
    ])
    assert.isUndefined(json.frames![1].target)

    const fromJSON = createFrame8141Tx(
      {
        chainId: json.chainId,
        nonce: json.nonce,
        sender: json.sender,
        frames: json.frames,
        maxFee: json.maxFee,
        maxPriorityFeePerGas: json.maxPriorityFeePerGas,
        blobVersionedHashes: json.blobVersionedHashes,
      },
      { common },
    )
    assert.deepEqual(fromJSON.serialize(), serialized)
  })

  it('elides proofs from the signature hash, committing to their length', () => {
    const tx = createFrame8141Tx(getTxData(), { common })
    const raw = tx.raw()
    const proofFrame = raw[4][0]
    const elided = [
      ...raw.slice(0, 4),
      [
        [
          ...proofFrame.slice(0, 5),
          [proofFrame[5].subarray(0, 64), bigIntToUnpaddedBytes(BigInt(65))],
        ],
        ...raw[4].slice(1),
      ],
      ...raw.slice(5),
    ]
    const message = concatBytes(new Uint8Array([6]), RLP.encode(elided as any))

    assert.deepEqual(tx.getMessageToSign(), message)
    assert.deepEqual(tx.getHashedMessageToSign(), keccak_256(message))

    const proof = new Uint8Array(65).fill(7)
    const withProof = tx.withProofs([proof])
    assert.deepEqual(withProof.sigHash(), tx.sigHash())
    assert.notDeepEqual(withProof.hash(), tx.hash())

    const longer = createFrame8141Tx(getTxData({ frames: getFrames(66) }), { common })
    assert.notDeepEqual(longer.sigHash(), tx.sigHash())

    assert.throws(() => tx.withProofs([new Uint8Array(64)]), 'Proof 0 must be 65 bytes')
    assert.throws(() => tx.withProofs([]), 'Expected 1 proofs')
  })

  it('computes the transaction hash from the sig hash and the witness hash', () => {
    const proofs = [new Uint8Array(65).fill(1), hexToBytes('0x')]
    const tx = createFrame8141Tx(
      getTxData({
        frames: [
          createProofFrame({ verifier: SECP256K1_VERIFIER, key: SENDER.bytes, proof: proofs[0] }),
          createProofFrame({ verifier: MLDSA44_VERIFIER, key: `0x${'aa'.repeat(32)}`, proof: 0 }),
          ...getFrames().slice(1),
        ],
      }),
      { common },
    )
    const witnessHash = keccak_256(concatBytes(...proofs.map((proof) => keccak_256(proof))))
    const expected = keccak_256(
      concatBytes(new Uint8Array([6]), RLP.encode([tx.sigHash(), witnessHash])),
    )

    assert.deepEqual(tx.hash(), expected)

    const noProofs = createFrame8141Tx(getTxData({ frames: getFrames().slice(1) }), { common })
    assert.deepEqual(
      noProofs.hash(),
      keccak_256(
        concatBytes(
          new Uint8Array([6]),
          RLP.encode([noProofs.sigHash(), keccak_256(new Uint8Array())]),
        ),
      ),
    )
  })

  it('computes gas and fees', () => {
    const tx = createFrame8141Tx(getTxData(), { common })

    // 12000 + 4 * 475 + 6000 value cost
    const mandatory = BigInt(19900)
    // Claim: 44 zero bytes * 4 + 20 non-zero * 16, proof: 65 * 16,
    // transfer: 31 * 4 + 5 * 16, 0x0011: 4 + 16
    assert.strictEqual(tx.getDataGas(), BigInt(176 + 320 + 1040 + 204 + 20))
    assert.strictEqual(tx.getIntrinsicGas(), mandatory + BigInt(1760))
    // 64 per frame data byte: 129 + 0 + 36 + 2
    assert.strictEqual(tx.getFloorGas(), mandatory + BigInt(64 * 167))
    // Standard: intrinsic + 3100 + 50000 + 100000 + 21000 + 200000
    assert.strictEqual(tx.getMaxGas(), BigInt(21660 + 374100))
    assert.strictEqual(tx.getMinimumGasLimit(), tx.getFloorGas())

    // A proof is priced by length alone
    const zeroProof = createFrame8141Tx(getTxData({ frames: getFrames(65) }), { common })
    const signedProof = zeroProof.withProofs([new Uint8Array(65).fill(0xff)])
    assert.strictEqual(signedProof.getIntrinsicGas(), zeroProof.getIntrinsicGas())

    const maxGas = tx.getMaxGas()
    const baseFee = BigInt(2000000000)
    assert.strictEqual(tx.getRequiredMaxFee(baseFee), maxGas * baseFee)
    // At 1 gwei the full tip fits within maxFee
    assert.strictEqual(
      tx.getUpfrontCost(BigInt(1000000000)),
      maxGas * BigInt(1000000000) + maxGas * tx.maxPriorityFeePerGas,
    )
    // maxFee covers the base fee and part of the tip
    assert.strictEqual(tx.getUpfrontCost(baseFee), tx.maxFee)
    assert.strictEqual(tx.getEffectivePriorityFee(baseFee), (tx.maxFee - maxGas * baseFee) / maxGas)
    // At zero base fee the full tip fits
    assert.strictEqual(tx.getUpfrontCost(), maxGas * tx.maxPriorityFeePerGas)

    const blob = createFrame8141Tx(getTxData({ blobVersionedHashes: [`0x01${'00'.repeat(31)}`] }), {
      common,
    })
    assert.strictEqual(
      blob.getRequiredMaxFee(BigInt(1), BigInt(2)),
      blob.getMaxGas() + BigInt(131072 * 2),
    )
  })

  it('builds proof frames', () => {
    const frame = createProofFrame({ verifier: SECP256K1_VERIFIER, key: SENDER.bytes, proof: 65 })

    assert.strictEqual(frame.mode, FrameMode.Proof)
    assert.strictEqual(frame.gasLimit, 3100)
    assert.deepEqual(
      frame.data,
      concatBytes(setLengthLeft(SENDER.bytes, 32), new Uint8Array(32), new Uint8Array(65)),
    )

    assert.strictEqual(getProtocolVerifierGas(SECP256K1_VERIFIER), 3000)
    assert.strictEqual(getProtocolVerifierGas(P256_VERIFIER), 6900)
    assert.strictEqual(getProtocolVerifierGas(LEANSPHINCS_VERIFIER), 13200)
    assert.strictEqual(getProtocolVerifierGas(MLDSA44_VERIFIER), 4500)
    assert.strictEqual(getProtocolVerifierGas(SLHDSA_VERIFIER), 30000)
    assert.isUndefined(getProtocolVerifierGas(EXPIRY_VERIFIER))

    assert.throws(
      () => createProofFrame({ verifier: `0x${'44'.repeat(20)}`, key: SENDER.bytes, proof: 1 }),
      'gas limit is required',
    )
    assert.throws(
      () => createProofFrame({ verifier: SECP256K1_VERIFIER, key: '0x01', proof: 1 }),
      'key must be 32 bytes',
    )
    assert.throws(
      () =>
        createProofFrame({
          verifier: SECP256K1_VERIFIER,
          key: SENDER.bytes,
          msg: '0x01',
          proof: 1,
        }),
      'msg must be 32 bytes',
    )
  })

  it('verifies secp256k1 and P256 claims', () => {
    const unsigned = createFrame8141Tx(getTxData(), { common })
    const vrs = signSecp256k1(unsigned.sigHash())

    const wrongKey = createFrame8141Tx(
      getTxData({
        frames: [
          createProofFrame({
            verifier: SECP256K1_VERIFIER,
            key: `0x${'44'.repeat(20)}`,
            proof: 65,
          }),
          ...getFrames().slice(1),
        ],
      }),
      { common },
    )
    assert.include(
      wrongKey.withProofs([signSecp256k1(wrongKey.sigHash())]).getValidationErrors()[0],
      'signer mismatch',
    )

    const highS = new Uint8Array(vrs)
    highS[0] = 2
    assert.include(unsigned.withProofs([highS]).getValidationErrors()[0], 'invalid secp256k1')

    const p256Key = hexToBytes(`0x${'47'.repeat(32)}`)
    const publicKey = p256.getPublicKey(p256Key, false).subarray(1)
    const p256Tx = createFrame8141Tx(
      getTxData({
        frames: [
          createProofFrame({
            verifier: P256_VERIFIER,
            key: keccak_256(publicKey).subarray(12),
            proof: 128,
          }),
          ...getFrames().slice(1),
        ],
      }),
      { common },
    )
    const signature = p256.sign(p256Tx.sigHash(), p256Key, { prehash: false, lowS: true })
    const signed = p256Tx.withProofs([concatBytes(signature, publicKey)])
    assert.isTrue(signed.verifySignature(), signed.getValidationErrors().join(', '))

    const tampered = concatBytes(signature, publicKey)
    tampered[0] ^= 1
    assert.isFalse(p256Tx.withProofs([tampered]).verifySignature())
  })

  it('rejects sign and addSignature', () => {
    const tx = createFrame8141Tx(getTxData(), { common })
    assert.throws(() => tx.sign(), 'use withProofs')
    assert.throws(() => tx.addSignature(), 'use withProofs')
  })

  it('rejects malformed encodings', () => {
    const raw = createFrame8141Tx(getTxData(), { common }).raw()

    assert.throws(
      () => createFrame8141TxFromBytesArray([...raw, []] as unknown as TxValuesArray, { common }),
      'Only expecting 7 values',
    )
    assert.throws(
      () =>
        createFrame8141TxFromBytesArray(
          [raw[0], [new Uint8Array([1])], ...raw.slice(2)] as TxValuesArray,
          { common },
        ),
      'nonce keys are reserved',
    )
    assert.throws(
      () =>
        createFrame8141TxFromBytesArray(
          [...raw.slice(0, 5), [raw[5][0]], raw[6]] as unknown as TxValuesArray,
          { common },
        ),
      'fees must hold 2 values',
    )
  })

  describe('static validation', () => {
    const proofFrame = (data: PrefixedHexString, extra: Partial<FrameData> = {}): FrameData => ({
      mode: FrameMode.Proof,
      target: SECP256K1_VERIFIER,
      gasLimit: 3100,
      data,
      ...extra,
    })
    const claim: PrefixedHexString = `0x${'01'.repeat(32)}${'00'.repeat(32)}`

    const cases: [string, Partial<TxData>, string][] = [
      ['nonce keys', { nonceKeys: [0] }, 'nonce keys are reserved'],
      ['no frames', { frames: [] }, 'frame count'],
      [
        'too many frames',
        { frames: Array.from({ length: 65 }, () => ({ mode: FrameMode.Default })) },
        'frame count',
      ],
      ['unknown mode', { frames: [{ mode: 4 }] }, 'unknown frame mode'],
      [
        'proof frame after another frame',
        { frames: [{ mode: FrameMode.Default }, proofFrame(claim)] },
        'proof frames must lead',
      ],
      [
        'proof frame flags',
        { frames: [proofFrame(claim, { flags: FrameFlags.ApprovePayment })] },
        'proof frame flags must be zero',
      ],
      [
        'proof frame state gas',
        { frames: [proofFrame(claim, { stateGasLimit: 1 })] },
        'proof frame state gas limit must be zero',
      ],
      [
        'proof frame value',
        { frames: [proofFrame(claim, { value: 1 })] },
        'non-zero value outside SENDER',
      ],
      [
        'short proof frame data',
        { frames: [proofFrame(`0x${'01'.repeat(63)}`)] },
        'non-zero key and a msg',
      ],
      [
        'zero proof frame key',
        { frames: [proofFrame(`0x${'00'.repeat(64)}`)] },
        'non-zero key and a msg',
      ],
      [
        'reserved flags',
        { frames: [{ mode: FrameMode.Default, flags: 8 }] },
        'reserved frame flags',
      ],
      [
        'value outside SENDER',
        { frames: [{ mode: FrameMode.Default, value: 1 }] },
        'non-zero value outside SENDER',
      ],
      [
        'execution approval on another target',
        {
          frames: [
            {
              mode: FrameMode.Verify,
              flags: FrameFlags.ApproveExecution,
              target: `0x${'44'.repeat(20)}`,
            },
          ],
        },
        'execution approval flag outside sender target',
      ],
      [
        'atomic batch on last frame',
        { frames: [{ mode: FrameMode.Sender, flags: FrameFlags.AtomicBatch }] },
        'atomic batch flag set on last frame',
      ],
      [
        'atomic batch into VERIFY',
        {
          frames: [
            { mode: FrameMode.Sender, flags: FrameFlags.AtomicBatch },
            { mode: FrameMode.Verify },
          ],
        },
        'atomic batches cannot contain verify',
      ],
      [
        'approval scope in batch',
        {
          frames: [
            { mode: FrameMode.Sender, flags: FrameFlags.AtomicBatch },
            { mode: FrameMode.Sender, flags: FrameFlags.ApprovePayment },
          ],
        },
        'cannot carry approval scope',
      ],
      [
        'expiry verifier with state gas',
        {
          frames: [
            {
              mode: FrameMode.Verify,
              target: EXPIRY_VERIFIER,
              stateGasLimit: 1,
              data: `0x${'00'.repeat(8)}`,
            },
          ],
        },
        'expiry verifier frame',
      ],
      [
        'multiple expiry verifiers',
        {
          frames: [
            { mode: FrameMode.Verify, target: EXPIRY_VERIFIER, data: `0x${'00'.repeat(8)}` },
            { mode: FrameMode.Verify, target: EXPIRY_VERIFIER, data: `0x${'00'.repeat(8)}` },
          ],
        },
        'multiple expiry verifier frames',
      ],
      [
        'invalid blob hash version',
        { blobVersionedHashes: [`0x02${'00'.repeat(31)}`] },
        'blob versioned hashes',
      ],
      ['max nonce', { nonce: BigInt('0xffffffffffffffff') }, 'nonce cannot equal or exceed'],
      [
        'total frame gas overflow',
        {
          frames: [
            { mode: FrameMode.Sender, stateGasLimit: BigInt('0xffffffffffffffff') },
            { mode: FrameMode.Sender, stateGasLimit: 1 },
          ],
        },
        'total frame gas',
      ],
      [
        'gas above cap',
        { frames: [{ mode: FrameMode.Sender, gasLimit: 16777216 }] },
        'transaction gas limit too high',
      ],
      ['wrong chain ID', { chainId: 1 }, 'not matching the derived chain ID'],
    ]

    for (const [name, overrides, message] of cases) {
      it(`rejects ${name}`, () => {
        assert.throws(() => createFrame8141Tx(getTxData(overrides), { common }), message)
      })
    }

    it('accepts state gas above the execution cap', () => {
      const tx = createFrame8141Tx(
        getTxData({ frames: [{ mode: FrameMode.Sender, stateGasLimit: 20000000 }] }),
        { common },
      )
      assert.isAbove(Number(tx.gasLimit), 16777216)
    })
  })
})
