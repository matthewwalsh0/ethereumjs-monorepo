import { RLP } from '@ethereumjs/rlp'
import {
  Address,
  BIGINT_0,
  EthereumJSErrorWithoutCode,
  MAX_UINT64,
  SECP256K1_ORDER_DIV_2,
  bigIntToHex,
  bigIntToUnpaddedBytes,
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  ecrecover,
  equalsBytes,
  hexToBytes,
  publicToAddress,
} from '@ethereumjs/util'
import { p256 } from '@noble/curves/nist.js'
import { keccak_256 } from '@noble/hashes/sha3.js'

import { FrameFlags, FrameMode, FrameSignatureScheme } from '../types.ts'

import type { Common } from '@ethereumjs/common'
import type {
  Frame,
  FrameBytes,
  FrameSignature,
  FrameSignatureBytes,
  JSONFrame,
  JSONFrameSignature,
} from '../types.ts'

/** VERIFY frames targeting this contract check the transaction expiry. */
export const FRAME_EXPIRY_VERIFIER = new Address(
  hexToBytes('0x81413f0cf12e9b6a49b1d0439e081c577d57ffff'),
)

const EXPIRY_DATA_LENGTH = 8
const FLAGS_LIMIT = BigInt(0x8)
const P256_ORDER = p256.Point.CURVE().n
const P256_ORDER_DIV_2 = P256_ORDER >> BigInt(1)

/**
 * Minimal view of a frame transaction used by the helpers below.
 */
export type FrameTxFields = {
  readonly common: Common
  readonly frames: Frame[]
  readonly nonce: bigint
  readonly nonceKeys: bigint[]
  readonly sender: Address
  readonly signatures: FrameSignature[]
}

/**
 * Encodes frames as RLP-ready byte arrays.
 * @param frames - Frames to encode
 * @returns Byte arrays per frame
 */
export function framesToBytes(frames: Frame[]): FrameBytes[] {
  return frames.map((frame) => [
    bigIntToUnpaddedBytes(frame.mode),
    bigIntToUnpaddedBytes(frame.flags),
    frame.target?.bytes ?? new Uint8Array(0),
    [bigIntToUnpaddedBytes(frame.gasLimit), bigIntToUnpaddedBytes(frame.stateGasLimit)],
    bigIntToUnpaddedBytes(frame.value),
    frame.data,
  ])
}

/**
 * Encodes signature list entries as RLP-ready byte arrays.
 * @param signatures - Entries to encode
 * @param elide - Replace the signature of entries with an empty `msg` by empty bytes
 * @returns Byte arrays per entry
 */
export function signaturesToBytes(
  signatures: FrameSignature[],
  elide = false,
): FrameSignatureBytes[] {
  return signatures.map((entry) => [
    bigIntToUnpaddedBytes(entry.scheme),
    entry.signer,
    entry.msg,
    elide && entry.msg.length === 0 ? new Uint8Array(0) : entry.signature,
  ])
}

/**
 * Converts frames to their JSON representation.
 * @param frames - Frames to convert
 * @returns JSON frames
 */
export function framesToJSON(frames: Frame[]): JSONFrame[] {
  return frames.map((frame) => ({
    mode: bigIntToHex(frame.mode),
    flags: bigIntToHex(frame.flags),
    target: frame.target?.toString(),
    gasLimit: bigIntToHex(frame.gasLimit),
    stateGasLimit: bigIntToHex(frame.stateGasLimit),
    value: bigIntToHex(frame.value),
    data: bytesToHex(frame.data),
  }))
}

/**
 * Converts signature list entries to their JSON representation.
 * @param signatures - Entries to convert
 * @returns JSON entries
 */
export function signaturesToJSON(signatures: FrameSignature[]): JSONFrameSignature[] {
  return signatures.map((entry) => ({
    scheme: bigIntToHex(entry.scheme),
    signer: bytesToHex(entry.signer),
    msg: bytesToHex(entry.msg),
    signature: bytesToHex(entry.signature),
  }))
}

/**
 * Checks the static constraints of a frame transaction (EIP-8141 and EIP-8250).
 * @param tx - Frame transaction fields
 * @throws If any constraint is violated
 */
export function validateStatic(
  tx: FrameTxFields & {
    readonly blobVersionedHashes: Uint8Array[]
    readonly maxFeePerBlobGas: bigint
  },
) {
  const { common, frames, nonceKeys, sender, signatures } = tx
  const maxFrames = common.param('frameTxMaxFrames')

  if (frames.length === 0 || BigInt(frames.length) > maxFrames) {
    throw invalid(`frame count must be greater than 0 and at most ${maxFrames}`)
  }

  for (const entry of signatures) {
    switch (entry.scheme) {
      case BigInt(FrameSignatureScheme.Secp256k1):
      case BigInt(FrameSignatureScheme.P256):
        if (entry.signer.length !== 0 && entry.signer.length !== 20) {
          throw invalid('signer must be empty or a 20-byte address')
        }
        break
      case BigInt(FrameSignatureScheme.Arbitrary):
        if (entry.signer.length !== 0) {
          throw invalid('arbitrary signature signer must be empty')
        }
        break
      default:
        throw invalid('unknown signature scheme')
    }

    if (entry.msg.length !== 0 && entry.msg.length !== 32) {
      throw invalid('signature msg must be empty or 32 bytes')
    }

    if (entry.msg.length === 32 && bytesToBigInt(entry.msg) === BIGINT_0) {
      throw invalid('explicit zero digest is invalid')
    }
  }

  let expiryVerifierFrames = 0

  for (const [i, frame] of frames.entries()) {
    const previous = i > 0 ? frames[i - 1] : undefined
    const next = frames[i + 1]
    const isBatch = (frame.flags & BigInt(FrameFlags.AtomicBatch)) !== BIGINT_0
    const isVerifyOrPostTx = (mode: bigint) =>
      mode === BigInt(FrameMode.Verify) || mode === BigInt(FrameMode.PostTx)

    if (frame.mode > BigInt(FrameMode.PostTx)) {
      throw invalid('unknown frame mode')
    }

    if (previous?.mode === BigInt(FrameMode.PostTx) && frame.mode !== BigInt(FrameMode.PostTx)) {
      throw invalid('POST_TX frames must form a suffix')
    }

    if (frame.flags >= FLAGS_LIMIT) {
      throw invalid('reserved frame flags set')
    }

    if (frame.mode !== BigInt(FrameMode.Sender) && frame.value !== BIGINT_0) {
      throw invalid('non-zero value outside SENDER mode')
    }

    if (
      (frame.flags & BigInt(FrameFlags.ApproveExecution)) !== BIGINT_0 &&
      frame.target !== undefined &&
      !frame.target.equals(sender)
    ) {
      throw invalid('execution approval flag outside sender target')
    }

    if (isBatch) {
      if (isVerifyOrPostTx(frame.mode) || next === undefined || isVerifyOrPostTx(next.mode)) {
        throw invalid(
          next === undefined
            ? 'atomic batch flag set on last frame'
            : 'atomic batches cannot contain verify or post-tx frames',
        )
      }
    }

    const isInBatch =
      isBatch ||
      (previous !== undefined && (previous.flags & BigInt(FrameFlags.AtomicBatch)) !== BIGINT_0)

    if (isInBatch && (frame.flags & BigInt(FrameFlags.ApproveScopeMask)) !== BIGINT_0) {
      throw invalid('atomic batch frames cannot carry approval scope')
    }

    if (isExpiryVerifier(frame)) {
      expiryVerifierFrames++

      if (
        frame.flags !== BIGINT_0 ||
        frame.value !== BIGINT_0 ||
        frame.stateGasLimit !== BIGINT_0 ||
        frame.data.length !== EXPIRY_DATA_LENGTH
      ) {
        throw invalid(
          'expiry verifier frame must have no flags, value or state gas and 8 bytes of data',
        )
      }
    }
  }

  if (expiryVerifierFrames > 1) {
    throw invalid('multiple expiry verifier frames')
  }

  if (nonceKeys.length === 0 || BigInt(nonceKeys.length) > common.param('frameTxMaxNonceKeys')) {
    throw invalid('invalid nonce key count')
  }

  for (let i = 1; i < nonceKeys.length; i++) {
    if (nonceKeys[i] <= nonceKeys[i - 1]) {
      throw invalid('nonce keys not strictly increasing')
    }
  }

  if (nonceKeys[0] === BIGINT_0 && nonceKeys.length > 1) {
    throw invalid('zero nonce key alongside other keys')
  }

  if (tx.blobVersionedHashes.length === 0 && tx.maxFeePerBlobGas !== BIGINT_0) {
    throw invalid('max fee per blob gas must be zero without blobs')
  }

  const { execution } = getBudgetTotals(tx)
  const derived = getIntrinsicGas(tx) + execution
  const floor = getFloorGas(tx)
  const maxGas = common.param('frameTxMaxGas')

  if ((derived > floor ? derived : floor) > maxGas) {
    throw invalid(`transaction gas limit too high (cap: ${maxGas})`)
  }
}

/**
 * Returns the bytes charged as calldata: the RLP of the nonce keys and
 * sequence, frame data, and the signer, msg and signature of every entry.
 * @param tx - Frame transaction fields
 * @returns Charged byte fields
 */
export function getChargedData(tx: FrameTxFields): Uint8Array[] {
  return [
    RLP.encode(tx.nonceKeys.map(bigIntToUnpaddedBytes)),
    RLP.encode(bigIntToUnpaddedBytes(tx.nonce)),
    ...tx.frames.map((frame) => frame.data),
    ...tx.signatures.flatMap((entry) => [entry.signer, entry.msg, entry.signature]),
  ]
}

/**
 * Returns the gas charged for the charged calldata bytes.
 * @param tx - Frame transaction fields
 * @returns Data gas
 */
export function getDataGas(tx: FrameTxFields): bigint {
  const zeroGas = tx.common.param('txDataZeroGas')
  const nonZeroGas = tx.common.param('txDataNonZeroGas')
  let gas = BIGINT_0

  for (const data of getChargedData(tx)) {
    for (const byte of data) {
      gas += byte === 0 ? zeroGas : nonZeroGas
    }
  }

  return gas
}

/**
 * Returns the costs a frame transaction always pays: the base and per-frame
 * costs, signature verification, value transfers to other accounts, and the
 * access of non-zero nonce keys.
 * @param tx - Frame transaction fields
 * @returns Mandatory gas
 */
export function getMandatoryGas(tx: FrameTxFields): bigint {
  const { common, frames, nonceKeys, sender, signatures } = tx

  let gas =
    common.param('frameTxIntrinsicGas') + BigInt(frames.length) * common.param('frameTxPerFrameGas')

  for (const entry of signatures) {
    gas += getSignatureGas(common, entry)
  }

  for (const frame of frames) {
    if (frame.value !== BIGINT_0 && frame.target !== undefined && !frame.target.equals(sender)) {
      gas += common.param('frameTxValueCost')
    }
  }

  if (!hasLegacyNonceKeys(nonceKeys)) {
    gas += BigInt(nonceKeys.length) * common.param('frameTxKeyedNonceAccessGas')
  }

  return gas
}

/**
 * Returns the intrinsic execution gas: the mandatory costs plus the calldata
 * cost of the charged bytes.
 * @param tx - Frame transaction fields
 * @returns Intrinsic gas
 */
export function getIntrinsicGas(tx: FrameTxFields): bigint {
  return getMandatoryGas(tx) + getDataGas(tx)
}

/**
 * Returns the calldata floor (EIP-7623, EIP-7976), anchored on the mandatory costs.
 * @param tx - Frame transaction fields
 * @returns Floor gas
 */
export function getFloorGas(tx: FrameTxFields): bigint {
  const { common } = tx
  const length = getChargedData(tx).reduce((total, data) => total + data.length, 0)

  return (
    getMandatoryGas(tx) +
    BigInt(length) *
      common.param('frameTxTokenPerNonZeroByte') *
      common.param('frameTxCostFloorPerToken')
  )
}

/**
 * Returns the total gas budget of the frames in each dimension.
 * @param tx - Frame transaction fields
 * @returns Execution and state budgets
 */
export function getBudgetTotals(tx: Pick<FrameTxFields, 'frames'>) {
  return tx.frames.reduce(
    (totals, frame) => ({
      execution: totals.execution + frame.gasLimit,
      state: totals.state + frame.stateGasLimit,
    }),
    { execution: BIGINT_0, state: BIGINT_0 },
  )
}

/**
 * Returns the inclusion gas limit: the larger of intrinsic gas plus all frame
 * budgets, and the calldata floor plus the state budget.
 * @param tx - Frame transaction fields
 * @returns Gas limit
 */
export function getGasLimit(tx: FrameTxFields): bigint {
  const { execution, state } = getBudgetTotals(tx)
  const standard = getIntrinsicGas(tx) + execution + state
  const floor = getFloorGas(tx) + state

  return standard > floor ? standard : floor
}

/**
 * Validates the protocol-verified signature list entries against the
 * canonical signature hash. ARBITRARY entries are not validated.
 * @param tx - Frame transaction fields
 * @param sigHash - Canonical signature hash
 * @returns Error messages, empty when every entry is valid
 */
export function getSignatureErrors(tx: FrameTxFields, sigHash: Uint8Array): string[] {
  return tx.signatures.flatMap((entry, index) => {
    const error = getSignatureError(tx, entry, sigHash)
    return error === undefined ? [] : [`${error}: entry ${index}`]
  })
}

/**
 * Checks whether the nonce key set selects the account nonce.
 * @param nonceKeys - Nonce keys
 * @returns True if the keys are exactly `[0]`
 */
export function hasLegacyNonceKeys(nonceKeys: bigint[]): boolean {
  return nonceKeys.length === 1 && nonceKeys[0] === BIGINT_0
}

/**
 * Checks whether the frame is an expiry verifier frame.
 * @param frame - Frame
 * @returns True for VERIFY frames targeting the expiry verifier
 */
export function isExpiryVerifier(frame: Frame): boolean {
  return (
    frame.mode === BigInt(FrameMode.Verify) &&
    frame.target !== undefined &&
    frame.target.equals(FRAME_EXPIRY_VERIFIER)
  )
}

/**
 * Checks that every value of a frame fits its encoding limit.
 * @param frame - Frame
 * @throws If a value overflows
 */
export function validateFrameValues(frame: Frame) {
  for (const [key, value] of Object.entries({
    mode: frame.mode,
    flags: frame.flags,
    gasLimit: frame.gasLimit,
    stateGasLimit: frame.stateGasLimit,
  })) {
    if (value > MAX_UINT64) {
      throw invalid(`frame ${key} cannot exceed MAX_UINT64 (2^64-1)`)
    }
  }
}

function getSignatureGas(common: Common, entry: FrameSignature): bigint {
  switch (entry.scheme) {
    case BigInt(FrameSignatureScheme.Secp256k1):
      return common.param('frameTxSecp256k1SignatureGas')
    case BigInt(FrameSignatureScheme.P256):
      return common.param('frameTxP256SignatureGas')
    default:
      return common.param('frameTxArbitrarySignatureGas')
  }
}

function getSignatureError(
  tx: FrameTxFields,
  entry: FrameSignature,
  sigHash: Uint8Array,
): string | undefined {
  const msg = entry.msg.length === 0 ? sigHash : entry.msg
  const signer = entry.signer.length === 0 ? tx.sender : new Address(entry.signer)
  const { signature } = entry

  switch (entry.scheme) {
    case BigInt(FrameSignatureScheme.Secp256k1): {
      if (signature.length !== 65) {
        return 'invalid secp256k1 signature length'
      }

      const v = BigInt(signature[0])
      const r = signature.subarray(1, 33)
      const s = signature.subarray(33, 65)

      if (v > BigInt(1) || bytesToBigInt(s) > SECP256K1_ORDER_DIV_2) {
        return 'invalid secp256k1 signature values'
      }

      try {
        const ecrecoverFunction = tx.common.customCrypto.ecrecover ?? ecrecover
        const publicKey = ecrecoverFunction(msg, v, r, s)
        return equalsBytes(publicToAddress(publicKey), signer.bytes) ? undefined : 'signer mismatch'
      } catch {
        return 'invalid secp256k1 signature'
      }
    }

    case BigInt(FrameSignatureScheme.P256): {
      if (signature.length !== 128) {
        return 'invalid P256 signature length'
      }

      const r = bytesToBigInt(signature.subarray(0, 32))
      const s = bytesToBigInt(signature.subarray(32, 64))
      const publicKey = signature.subarray(64, 128)

      if (r <= BIGINT_0 || s <= BIGINT_0 || r >= P256_ORDER || s > P256_ORDER_DIV_2) {
        return 'invalid P256 signature values'
      }

      if (!equalsBytes(keccak_256(publicKey).subarray(12), signer.bytes)) {
        return 'signer mismatch'
      }

      try {
        const isValid = p256.verify(
          signature.subarray(0, 64),
          msg,
          concatBytes(new Uint8Array([4]), publicKey),
          { lowS: false, prehash: false },
        )
        return isValid ? undefined : 'invalid P256 signature'
      } catch {
        return 'invalid P256 signature'
      }
    }

    default:
      return undefined
  }
}

function invalid(message: string) {
  return EthereumJSErrorWithoutCode(`Invalid EIP-8141 frame transaction: ${message}`)
}
