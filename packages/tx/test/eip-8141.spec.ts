import { Common, Hardfork, Mainnet, createCustomCommon } from '@ethereumjs/common'
import { bytesToHex, concatBytes, createAddressFromPrivateKey, hexToBytes } from '@ethereumjs/util'
import { p256 } from '@noble/curves/nist.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { assert, describe, it } from 'vitest'

import {
  FrameFlags,
  FrameMode,
  FrameSignatureScheme,
  TransactionType,
  createFrame8141Tx,
  createFrame8141TxFromRLP,
  createTx,
  createTxFromRLP,
  isFrame8141Tx,
} from '../src/index.ts'

import type { PrefixedHexString } from '@ethereumjs/util'
import type { TxData } from '../src/8141/tx.ts'

const common = createCustomCommon({ chainId: 1337 }, Mainnet, {
  hardfork: Hardfork.Prague,
  eips: [8141],
})

const SENDER: PrefixedHexString = `0x${'33'.repeat(20)}`
const EXPIRY_VERIFIER: PrefixedHexString = '0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf'

/**
 * Vectors produced by the transaction controller's previous hand-rolled
 * encoder and cross-checked against the devnet geth implementation, including
 * the gas values.
 */
const VECTORS = [
  {
    raw: '0x06f8ad820539c18007943333333333333333333333333333333333333333f876ca010380c482c350808080f8480280941111111111111111111111111111111111111111c8830186a083030d408203e8a4a9059cbb00000000000000000000000000000000000000000000000000000000000000ffe08080942222222222222222222222222222222222222222c48252088080820011cccb80808087deadbeef00cafecb843b9aca00847735940080c0',
    sigHash: '0x7032ae6ca4051afefe960f87c3239215cf0fd6b10bbafeab7edb2c91c306954c',
    hash: '0xa93f2a983d5f7d7c77bcdfb6b1722269d4c4786d528d6e634294df4c430b8ee1',
    gasLimit: BigInt(390897),
    intrinsicGas: BigInt(19897),
    minimumGasLimit: BigInt(22597),
    nonceKeys: [0],
    nonce: 7,
    signatures: [{ scheme: 0, signature: '0xdeadbeef00cafe' as PrefixedHexString }],
  },
  {
    raw: '0x06f8ce820539c2010580943333333333333333333333333333333333333333f876ca010380c482c350808080f8480280941111111111111111111111111111111111111111c8830186a083030d408203e8a4a9059cbb00000000000000000000000000000000000000000000000000000000000000ffe08080942222222222222222222222222222222222222222c48252088080820011ecc480808001e68080a0abababababababababababababababababababababababababababababababab820203cb843b9aca00847735940080c0',
    sigHash: '0x8dc3bceab09e6cb1515d381dcf42368f8b59b5179f5d834fa409246ec4c89f7d',
    hash: '0x7b5f7448528a5d880cf52df0fd86302cdb884fae6da7ed6fddaee3c6130c934c',
    gasLimit: BigInt(415673),
    intrinsicGas: BigInt(44673),
    minimumGasLimit: BigInt(48753),
    nonceKeys: [1, 5],
    nonce: 0,
    signatures: [
      { scheme: 0, signature: '0x01' as PrefixedHexString },
      {
        scheme: 0,
        msg: `0x${'ab'.repeat(32)}` as PrefixedHexString,
        signature: '0x0203' as PrefixedHexString,
      },
    ],
  },
]

function getTxData(overrides: Partial<TxData> = {}): TxData {
  return {
    chainId: 1337,
    nonceKeys: [0],
    nonce: 7,
    sender: SENDER,
    frames: [
      { mode: FrameMode.Verify, flags: FrameFlags.ApproveExecutionAndPayment, gasLimit: 50000 },
      {
        mode: FrameMode.Sender,
        target: `0x${'11'.repeat(20)}`,
        gasLimit: 100000,
        stateGasLimit: 200000,
        value: 1000,
        data: `0xa9059cbb${'00'.repeat(31)}ff`,
      },
      {
        mode: FrameMode.Default,
        target: `0x${'22'.repeat(20)}`,
        gasLimit: 21000,
        data: '0x0011',
      },
    ],
    signatures: [],
    maxPriorityFeePerGas: 1000000000,
    maxFeePerGas: 2000000000,
    maxFeePerBlobGas: 0,
    ...overrides,
  }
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

  for (const [index, vector] of VECTORS.entries()) {
    it(`matches golden vector ${index}`, () => {
      const tx = createFrame8141Tx(
        getTxData({
          nonceKeys: vector.nonceKeys,
          nonce: vector.nonce,
          signatures: vector.signatures,
        }),
        { common },
      )

      assert.strictEqual(tx.type, TransactionType.FrameEIP8141)
      assert.strictEqual(bytesToHex(tx.serialize()), vector.raw)
      assert.strictEqual(bytesToHex(tx.getHashedMessageToSign()), vector.sigHash)
      assert.strictEqual(bytesToHex(tx.hash()), vector.hash)
      assert.strictEqual(tx.gasLimit, vector.gasLimit)
      assert.strictEqual(tx.getIntrinsicGas(), vector.intrinsicGas)
      assert.strictEqual(tx.getMinimumGasLimit(), vector.minimumGasLimit)
      assert.isTrue(tx.isValid())
    })

    it(`round-trips golden vector ${index} through RLP and the factory`, () => {
      const serialized = hexToBytes(vector.raw as PrefixedHexString)
      const tx = createFrame8141TxFromRLP(serialized, { common })
      const fromFactory = createTxFromRLP(serialized, { common })

      assert.isTrue(isFrame8141Tx(fromFactory))
      assert.strictEqual(bytesToHex(tx.serialize()), vector.raw)
      assert.strictEqual(bytesToHex(fromFactory.serialize()), vector.raw)
      assert.strictEqual(bytesToHex(fromFactory.hash()), vector.hash)
    })
  }

  it('creates through createTx and round-trips through JSON', () => {
    const tx = createTx({ ...getTxData(), type: TransactionType.FrameEIP8141 }, { common })

    assert.isTrue(isFrame8141Tx(tx))

    const json = tx.toJSON()
    const fromJSON = createFrame8141Tx(
      {
        ...json,
        frames: json.frames!.map((frame) => ({ ...frame, target: frame.target ?? null })),
        gasLimit: undefined,
        data: undefined,
        value: undefined,
      } as TxData,
      { common },
    )

    assert.deepEqual(fromJSON.serialize(), tx.serialize())
    assert.strictEqual(json.sender, SENDER)
    assert.strictEqual(json.frames![0].target, undefined)
  })

  it('elides signatures with an empty msg from the signature hash', () => {
    const unsigned = createFrame8141Tx(
      getTxData({ signatures: [{ scheme: FrameSignatureScheme.Arbitrary }] }),
      { common },
    )
    const signed = unsigned.addSignatures([
      { scheme: FrameSignatureScheme.Arbitrary, signature: '0x1234' },
    ])

    assert.isFalse(unsigned.isSigned())
    assert.isTrue(signed.isSigned())
    assert.deepEqual(signed.getHashedMessageToSign(), unsigned.getHashedMessageToSign())
    assert.notDeepEqual(signed.hash(), unsigned.hash())
  })

  it('verifies secp256k1 signature entries', () => {
    const privateKey = hexToBytes(`0x${'46'.repeat(32)}`)
    const sender = createAddressFromPrivateKey(privateKey)
    const unsigned = createFrame8141Tx(
      getTxData({
        sender,
        signatures: [{ scheme: FrameSignatureScheme.Secp256k1 }],
      }),
      { common },
    )

    const signature = secp256k1.sign(unsigned.getHashedMessageToSign(), privateKey, {
      format: 'recovered',
      prehash: false,
    })
    // The recovered format is `recovery || r || s`, matching `v || r || s`
    const vrs = signature

    const signed = unsigned.addSignatures([
      { scheme: FrameSignatureScheme.Secp256k1, signature: vrs },
    ])
    assert.isTrue(signed.verifySignature(), signed.getValidationErrors().join(', '))

    const wrongSigner = unsigned.addSignatures([
      {
        scheme: FrameSignatureScheme.Secp256k1,
        signer: `0x${'44'.repeat(20)}`,
        signature: vrs,
      },
    ])
    assert.isFalse(wrongSigner.verifySignature())
    assert.include(wrongSigner.getValidationErrors()[0], 'signer mismatch')
  })

  it('verifies P256 signature entries', () => {
    const privateKey = hexToBytes(`0x${'47'.repeat(32)}`)
    const publicKey = p256.getPublicKey(privateKey, false).subarray(1)
    const sender = bytesToHex(keccak_256(publicKey).subarray(12)) as PrefixedHexString
    const unsigned = createFrame8141Tx(
      getTxData({ sender, signatures: [{ scheme: FrameSignatureScheme.P256 }] }),
      { common },
    )

    const signature = p256.sign(unsigned.getHashedMessageToSign(), privateKey, { prehash: false })
    const signed = unsigned.addSignatures([
      { scheme: FrameSignatureScheme.P256, signature: concatBytes(signature, publicKey) },
    ])
    assert.isTrue(signed.verifySignature(), signed.getValidationErrors().join(', '))

    const tampered = concatBytes(signature, publicKey)
    tampered[0] ^= 1
    assert.isFalse(
      unsigned
        .addSignatures([{ scheme: FrameSignatureScheme.P256, signature: tampered }])
        .verifySignature(),
    )
  })

  it('charges keyed nonces and signatures', () => {
    const base = createFrame8141Tx(getTxData(), { common })
    const keyed = createFrame8141Tx(getTxData({ nonceKeys: [1] }), { common })
    const signature = createFrame8141Tx(
      getTxData({ signatures: [{ scheme: FrameSignatureScheme.P256 }] }),
      { common },
    )

    // rlp([1]) and rlp([0]) have the same size, only the keyed nonce access is added
    assert.strictEqual(keyed.getIntrinsicGas() - base.getIntrinsicGas(), BigInt(12100))
    // Scheme only, signer, msg and signature are empty
    assert.strictEqual(signature.getIntrinsicGas() - base.getIntrinsicGas(), BigInt(6700))
  })

  it('rejects sign and addSignature', () => {
    const tx = createFrame8141Tx(getTxData(), { common })
    assert.throws(() => tx.sign(), 'use addSignatures')
    assert.throws(() => tx.addSignature(), 'use addSignatures')
  })

  describe('static validation', () => {
    const cases: [string, Partial<TxData>, string][] = [
      ['no frames', { frames: [] }, 'frame count'],
      [
        'too many frames',
        { frames: Array.from({ length: 65 }, () => ({ mode: FrameMode.Default })) },
        'frame count',
      ],
      ['unknown mode', { frames: [{ mode: 4 }] }, 'unknown frame mode'],
      [
        'POST_TX before other frames',
        { frames: [{ mode: FrameMode.PostTx }, { mode: FrameMode.Default }] },
        'POST_TX frames must form a suffix',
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
      ['blob fee without blobs', { maxFeePerBlobGas: 1 }, 'max fee per blob gas'],
      ['no nonce keys', { nonceKeys: [] }, 'invalid nonce key count'],
      ['unsorted nonce keys', { nonceKeys: [2, 1] }, 'not strictly increasing'],
      ['zero nonce key with others', { nonceKeys: [0, 1] }, 'zero nonce key alongside'],
      ['max nonce', { nonce: BigInt('0xffffffffffffffff') }, 'nonce cannot equal or exceed'],
      [
        'signer on ARBITRARY entry',
        { signatures: [{ scheme: FrameSignatureScheme.Arbitrary, signer: SENDER }] },
        'arbitrary signature signer must be empty',
      ],
      [
        'short signer',
        { signatures: [{ scheme: FrameSignatureScheme.Secp256k1, signer: '0x01' }] },
        'signer must be empty or a 20-byte address',
      ],
      ['unknown scheme', { signatures: [{ scheme: 3 }] }, 'unknown signature scheme'],
      [
        'zero msg',
        {
          signatures: [{ scheme: FrameSignatureScheme.Arbitrary, msg: `0x${'00'.repeat(32)}` }],
        },
        'explicit zero digest',
      ],
      [
        'gas above cap',
        { frames: [{ mode: FrameMode.Sender, gasLimit: 16777216 }] },
        'transaction gas limit too high',
      ],
    ]

    for (const [name, overrides, message] of cases) {
      it(`rejects ${name}`, () => {
        assert.throws(() => createFrame8141Tx(getTxData(overrides), { common }), message)
      })
    }
  })
})
