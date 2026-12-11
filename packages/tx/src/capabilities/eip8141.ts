import {
  Address,
  BIGINT_0,
  EthereumJSErrorWithoutCode,
  MAX_UINT64,
  SECP256K1_ORDER,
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
  setLengthLeft,
} from '@ethereumjs/util'
import { p256 } from '@noble/curves/nist.js'
import { keccak_256 } from '@noble/hashes/sha3.js'

import { EXPIRY_VERIFIER, P256_VERIFIER, SECP256K1_VERIFIER } from '../8141/constants.ts'
import { FrameFlags, FrameMode } from '../types.ts'

import type { Common } from '@ethereumjs/common'
import type { Frame, FrameBytes, FrameClaim, JSONFrame } from '../types.ts'

const CLAIM_LENGTH = 64
const EXPIRY_DATA_LENGTH = 8
const FLAGS_LIMIT = BigInt(0x8)
const P256_ORDER = p256.Point.CURVE().n
const P256_ORDER_DIV_2 = P256_ORDER >> BigInt(1)
const PROOF = BigInt(FrameMode.Proof)
const VERSIONED_HASH_VERSION_KZG = 0x01

const EXPIRY_VERIFIER_ADDRESS = new Address(hexToBytes(EXPIRY_VERIFIER))
const P256_VERIFIER_ADDRESS = new Address(hexToBytes(P256_VERIFIER))
const SECP256K1_VERIFIER_ADDRESS = new Address(hexToBytes(SECP256K1_VERIFIER))

/**
 * Minimal view of a frame transaction used by the helpers below.
 */
export type FrameTxFields = {
  readonly common: Common
  readonly frames: Frame[]
  readonly sender: Address
}

/**
 * Encodes frames as RLP-ready byte arrays.
 * @param frames - Frames to encode
 * @param elide - Replace the data of proof frames by `[claim, len(proof)]`
 * @returns Byte arrays per frame
 */
export function framesToBytes(frames: Frame[], elide = false): FrameBytes[] {
  return frames.map((frame) => [
    bigIntToUnpaddedBytes(frame.mode),
    bigIntToUnpaddedBytes(frame.flags),
    frame.target?.bytes ?? new Uint8Array(0),
    [bigIntToUnpaddedBytes(frame.gasLimit), bigIntToUnpaddedBytes(frame.stateGasLimit)],
    bigIntToUnpaddedBytes(frame.value),
    elide && frame.mode === PROOF
      ? // The elided data is a list, which `FrameBytes` cannot express
        ([
          frame.data.subarray(0, CLAIM_LENGTH),
          bigIntToUnpaddedBytes(BigInt(frame.data.length - CLAIM_LENGTH)),
        ] as unknown as Uint8Array)
      : frame.data,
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
 * Returns the proofs of the proof frames, in frame order.
 * @param frames - Frames
 * @returns Proof bytes per proof frame
 */
export function getProofs(frames: Frame[]): Uint8Array[] {
  return frames
    .filter((frame) => frame.mode === PROOF)
    .map((frame) => frame.data.subarray(CLAIM_LENGTH))
}

/**
 * Returns the claims of the proof frames, in frame order.
 * @param tx - Frame transaction fields
 * @param sigHash - Canonical signature hash substituted for a zero `msg`
 * @returns Claims
 */
export function getClaims(tx: FrameTxFields, sigHash: Uint8Array): FrameClaim[] {
  return tx.frames
    .filter((frame) => frame.mode === PROOF)
    .map((frame) => {
      const msg = frame.data.subarray(32, CLAIM_LENGTH)

      return {
        verifier: frame.target ?? tx.sender,
        key: frame.data.subarray(0, 32),
        msg: msg.every((byte) => byte === 0) ? sigHash : msg,
        proof: frame.data.subarray(CLAIM_LENGTH),
      }
    })
}

/**
 * Computes the witness hash committing to every proof:
 * `keccak(keccak(proof_0) || keccak(proof_1) || ...)`.
 * @param frames - Frames
 * @param keccak - Keccak-256 function
 * @returns Witness hash
 */
export function getWitnessHash(
  frames: Frame[],
  keccak: (msg: Uint8Array) => Uint8Array = keccak_256,
): Uint8Array {
  return keccak(concatBytes(...getProofs(frames).map((proof) => keccak(proof))))
}

/**
 * Checks the static constraints of a frame transaction.
 * @param tx - Frame transaction fields
 * @throws If any constraint is violated
 */
export function validateStatic(tx: FrameTxFields & { readonly blobVersionedHashes: Uint8Array[] }) {
  const { common, frames, sender } = tx
  const maxFrames = common.param('frameTxMaxFrames')

  if (frames.length === 0 || BigInt(frames.length) > maxFrames) {
    throw invalid(`frame count must be greater than 0 and at most ${maxFrames}`)
  }

  for (const hash of tx.blobVersionedHashes) {
    if (hash.length !== 32 || hash[0] !== VERSIONED_HASH_VERSION_KZG) {
      throw invalid('blob versioned hashes must be 32 bytes with the KZG version')
    }
  }

  let expiryVerifierFrames = 0
  let totalGas = BIGINT_0

  for (const [i, frame] of frames.entries()) {
    const previous = i > 0 ? frames[i - 1] : undefined
    const next = frames[i + 1]
    const isBatch = (frame.flags & BigInt(FrameFlags.AtomicBatch)) !== BIGINT_0

    if (frame.mode > PROOF) {
      throw invalid('unknown frame mode')
    }

    if (frame.mode !== BigInt(FrameMode.Sender) && frame.value !== BIGINT_0) {
      throw invalid('non-zero value outside SENDER mode')
    }

    totalGas += frame.gasLimit + frame.stateGasLimit

    if (totalGas > MAX_UINT64) {
      throw invalid('total frame gas must be below 2^64')
    }

    if (frame.mode === PROOF) {
      if (previous !== undefined && previous.mode !== PROOF) {
        throw invalid('proof frames must lead the frame list')
      }

      if (frame.flags !== BIGINT_0) {
        throw invalid('proof frame flags must be zero')
      }

      if (frame.stateGasLimit !== BIGINT_0) {
        throw invalid('proof frame state gas limit must be zero')
      }

      if (
        frame.data.length < CLAIM_LENGTH ||
        frame.data.subarray(0, 32).every((byte) => byte === 0)
      ) {
        throw invalid('proof frame data must hold a non-zero key and a msg')
      }
    } else if (frame.flags >= FLAGS_LIMIT) {
      throw invalid('reserved frame flags set')
    }

    if (
      (frame.flags & BigInt(FrameFlags.ApproveExecution)) !== BIGINT_0 &&
      frame.target !== undefined &&
      !frame.target.equals(sender)
    ) {
      throw invalid('execution approval flag outside sender target')
    }

    if (isBatch) {
      if (
        frame.mode === BigInt(FrameMode.Verify) ||
        next === undefined ||
        next.mode === BigInt(FrameMode.Verify)
      ) {
        throw invalid(
          next === undefined
            ? 'atomic batch flag set on last frame'
            : 'atomic batches cannot contain verify frames',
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

  const { execution } = getBudgetTotals(tx)
  const derived = getIntrinsicGas(tx) + execution
  const floor = getFloorGas(tx)
  const maxGas = common.param('frameTxMaxGas')

  if ((derived > floor ? derived : floor) > maxGas) {
    throw invalid(`transaction gas limit too high (cap: ${maxGas})`)
  }
}

/**
 * Returns the calldata cost of the frame data. A proof is priced at the floor
 * token rate, as only its length is committed by the signature hash.
 * @param tx - Frame transaction fields
 * @returns Data gas
 */
export function getDataGas(tx: FrameTxFields): bigint {
  const tokenCost = tx.common.param('frameTxStandardTokenCost')
  let tokens = BIGINT_0

  for (const frame of tx.frames) {
    if (frame.mode === PROOF) {
      tokens += getTokens(frame.data.subarray(0, CLAIM_LENGTH))
      tokens += BigInt(frame.data.length - CLAIM_LENGTH) * BigInt(4)
    } else {
      tokens += getTokens(frame.data)
    }
  }

  return tokens * tokenCost
}

/**
 * Returns the intrinsic execution gas (`frame_tx_intrinsic_gas`): the
 * mandatory costs plus the frame data cost.
 * @param tx - Frame transaction fields
 * @returns Intrinsic gas
 */
export function getIntrinsicGas(tx: FrameTxFields): bigint {
  return getMandatoryGas(tx) + getDataGas(tx)
}

/**
 * Returns the calldata floor (`calldata_floor_gas`), matching the geth
 * devnet: the mandatory costs plus 64 gas per frame data byte.
 * @param tx - Frame transaction fields
 * @returns Floor gas
 */
export function getFloorGas(tx: FrameTxFields): bigint {
  const length = tx.frames.reduce((total, frame) => total + frame.data.length, 0)

  return getMandatoryGas(tx) + BigInt(length) * tx.common.param('frameTxFloorGasPerByte')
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
 * Returns `max_gas`: the larger of intrinsic gas plus all frame budgets, and
 * the calldata floor plus the state budget.
 * @param tx - Frame transaction fields
 * @returns Maximum gas
 */
export function getMaxGas(tx: FrameTxFields): bigint {
  const { execution, state } = getBudgetTotals(tx)
  const standard = getIntrinsicGas(tx) + execution + state
  const floor = getFloorGas(tx) + state

  return standard > floor ? standard : floor
}

/**
 * Validates the claims of proof frames targeting the SECP256K1 and P256
 * protocol verifiers. Other verifiers are not checked.
 * @param tx - Frame transaction fields
 * @param sigHash - Canonical signature hash
 * @returns Error messages, empty when every checked claim holds
 */
export function getClaimErrors(tx: FrameTxFields, sigHash: Uint8Array): string[] {
  return getClaims(tx, sigHash).flatMap((claim, index) => {
    const error = getClaimError(tx.common, claim)
    return error === undefined ? [] : [`${error}: proof frame ${index}`]
  })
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
    frame.target.equals(EXPIRY_VERIFIER_ADDRESS)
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

function getMandatoryGas(tx: FrameTxFields): bigint {
  const { common, frames, sender } = tx

  let gas =
    common.param('frameTxIntrinsicGas') + BigInt(frames.length) * common.param('frameTxPerFrameGas')

  for (const frame of frames) {
    if (frame.value !== BIGINT_0 && frame.target !== undefined && !frame.target.equals(sender)) {
      gas += common.param('frameTxValueCost')
    }
  }

  return gas
}

function getTokens(data: Uint8Array): bigint {
  let tokens = 0

  for (const byte of data) {
    tokens += byte === 0 ? 1 : 4
  }

  return BigInt(tokens)
}

function getClaimError(common: Common, claim: FrameClaim): string | undefined {
  const { key, msg, proof, verifier } = claim

  if (verifier.equals(SECP256K1_VERIFIER_ADDRESS)) {
    if (proof.length !== 65) {
      return 'invalid secp256k1 proof length'
    }

    const v = BigInt(proof[0])
    const r = bytesToBigInt(proof.subarray(1, 33))
    const s = bytesToBigInt(proof.subarray(33, 65))

    if (
      v > BigInt(1) ||
      r === BIGINT_0 ||
      r >= SECP256K1_ORDER ||
      s === BIGINT_0 ||
      s > SECP256K1_ORDER_DIV_2
    ) {
      return 'invalid secp256k1 proof values'
    }

    try {
      const ecrecoverFunction = common.customCrypto.ecrecover ?? ecrecover
      const publicKey = ecrecoverFunction(msg, v, proof.subarray(1, 33), proof.subarray(33, 65))
      return equalsBytes(setLengthLeft(publicToAddress(publicKey), 32), key)
        ? undefined
        : 'signer mismatch'
    } catch {
      return 'invalid secp256k1 proof'
    }
  }

  if (verifier.equals(P256_VERIFIER_ADDRESS)) {
    if (proof.length !== 128) {
      return 'invalid P256 proof length'
    }

    const r = bytesToBigInt(proof.subarray(0, 32))
    const s = bytesToBigInt(proof.subarray(32, 64))
    const publicKey = proof.subarray(64, 128)

    if (r <= BIGINT_0 || s <= BIGINT_0 || r >= P256_ORDER || s > P256_ORDER_DIV_2) {
      return 'invalid P256 proof values'
    }

    if (!equalsBytes(setLengthLeft(keccak_256(publicKey).subarray(12), 32), key)) {
      return 'signer mismatch'
    }

    try {
      const isValid = p256.verify(
        proof.subarray(0, 64),
        msg,
        concatBytes(new Uint8Array([4]), publicKey),
        { lowS: false, prehash: false },
      )
      return isValid ? undefined : 'invalid P256 proof'
    } catch {
      return 'invalid P256 proof'
    }
  }

  return undefined
}

function invalid(message: string) {
  return EthereumJSErrorWithoutCode(`Invalid EIP-8141 frame transaction: ${message}`)
}
