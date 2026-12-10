import {
  Address,
  BIGINT_0,
  EthereumJSErrorWithoutCode,
  MAX_INTEGER,
  bigIntToHex,
  bigIntToUnpaddedBytes,
  bytesToBigInt,
  bytesToHex,
  toBytes,
} from '@ethereumjs/util'
import { keccak_256 } from '@noble/hashes/sha3.js'

import * as EIP2718 from '../capabilities/eip2718.ts'
import * as EIP8141 from '../capabilities/eip8141.ts'
import { paramsTx } from '../params.ts'
import { TransactionType } from '../types.ts'
import { getCommon, valueOverflowCheck } from '../util/internal.ts'

import { createFrame8141Tx } from './constructors.ts'

import type { Common } from '@ethereumjs/common'
import type { AddressLike } from '@ethereumjs/util'
import type {
  TxData as AllTypesTxData,
  TxValuesArray as AllTypesTxValuesArray,
  Capability,
  Frame,
  FrameBytes,
  FrameData,
  FrameSignature,
  FrameSignatureBytes,
  FrameSignatureData,
  JSONTx,
  TransactionCache,
  TransactionInterface,
  TxOptions,
} from '../types.ts'

/** Plain-object input for {@link Frame8141Tx}. */
export type TxData = AllTypesTxData[typeof TransactionType.FrameEIP8141]
/** Devp2p byte-array encoding for {@link Frame8141Tx}. */
export type TxValuesArray = AllTypesTxValuesArray[typeof TransactionType.FrameEIP8141]

/**
 * Typed transaction executed as a sequence of frames that validate, pay for
 * and perform the sender's calls.
 *
 * Follows the devnet variant of EIP-8141 that selects EIP-8250 nonce keys and
 * authenticates through a signature list instead of `v`, `r` and `s`.
 *
 * - TransactionType: 6
 * - EIP: [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)
 */
export class Frame8141Tx implements TransactionInterface<typeof TransactionType.FrameEIP8141> {
  public type = TransactionType.FrameEIP8141

  // Tx data part (part of the RLP)
  public readonly chainId: bigint
  public readonly nonceKeys: bigint[]
  /** Sequence every selected nonce key must hold (`nonce_seq`) */
  public readonly nonce: bigint
  public readonly sender: Address
  public readonly frames: Frame[]
  public readonly signatures: FrameSignature[]
  public readonly maxPriorityFeePerGas: bigint
  public readonly maxFeePerGas: bigint
  public readonly maxFeePerBlobGas: bigint
  public readonly blobVersionedHashes: Uint8Array[]

  /** Derived from the frames, see {@link EIP8141.getGasLimit} */
  public readonly gasLimit: bigint

  // Fields of other transaction types, unused by frame transactions
  public readonly to?: Address = undefined
  public readonly value: bigint = BIGINT_0
  public readonly data: Uint8Array = new Uint8Array(0)
  public readonly v?: bigint = undefined
  public readonly r?: bigint = undefined
  public readonly s?: bigint = undefined

  public readonly common: Common

  readonly txOptions: TxOptions

  readonly cache: TransactionCache = {}

  protected activeCapabilities: number[] = [1559, 2718, 8141]

  /**
   * This constructor takes the values, validates them, assigns them and freezes the object.
   *
   * It is not recommended to use this constructor directly. Instead use
   * the module-level factory functions such as {@link createFrame8141Tx},
   * {@link createFrame8141TxFromRLP}, and {@link createFrame8141TxFromBytesArray}.
   *
   * @throws If EIP-8141 is not activated on the common
   * @throws If any static constraint of the transaction is violated
   */
  public constructor(txData: TxData, opts: TxOptions = {}) {
    this.common = getCommon(opts.common)
    this.common.updateParams(opts.params ?? paramsTx)
    this.txOptions = opts

    if (!this.common.isActivatedEIP(8141)) {
      throw EthereumJSErrorWithoutCode('EIP-8141 not enabled on Common')
    }

    const {
      blobVersionedHashes,
      chainId,
      frames,
      maxFeePerBlobGas,
      maxFeePerGas,
      maxPriorityFeePerGas,
      nonce,
      nonceKeys,
      sender,
      signatures,
    } = txData

    if (chainId !== undefined && bytesToBigInt(toBytes(chainId)) !== this.common.chainId()) {
      throw EthereumJSErrorWithoutCode(
        `Common chain ID ${this.common.chainId()} not matching the derived chain ID ${chainId}`,
      )
    }

    if (sender === undefined) {
      throw EthereumJSErrorWithoutCode('EIP-8141 frame transaction requires a sender')
    }

    this.chainId = this.common.chainId()
    this.nonceKeys = (nonceKeys ?? [BIGINT_0]).map((key) => bytesToBigInt(toBytes(key)))
    this.nonce = bytesToBigInt(toBytes(nonce))
    this.sender = toAddress(sender)
    this.frames = (frames ?? []).map(toFrame)
    this.signatures = (signatures ?? []).map(toFrameSignature)
    this.maxPriorityFeePerGas = bytesToBigInt(toBytes(maxPriorityFeePerGas))
    this.maxFeePerGas = bytesToBigInt(toBytes(maxFeePerGas))
    this.maxFeePerBlobGas = bytesToBigInt(toBytes(maxFeePerBlobGas))
    this.blobVersionedHashes = (blobVersionedHashes ?? []).map((hash) => toBytes(hash))

    valueOverflowCheck({
      maxFeePerBlobGas: this.maxFeePerBlobGas,
      maxFeePerGas: this.maxFeePerGas,
      maxPriorityFeePerGas: this.maxPriorityFeePerGas,
      ...Object.fromEntries(this.nonceKeys.map((key, index) => [`nonceKeys[${index}]`, key])),
      ...Object.fromEntries(
        this.frames.map((frame, index) => [`frames[${index}].value`, frame.value]),
      ),
    })

    // EIP-8250 limits the sequence to below 2^64-1
    valueOverflowCheck({ nonce: this.nonce }, 64, true)

    for (const frame of this.frames) {
      EIP8141.validateFrameValues(frame)
    }

    for (const hash of this.blobVersionedHashes) {
      if (hash.length !== 32) {
        throw EthereumJSErrorWithoutCode('Blob versioned hashes must be 32 bytes')
      }
    }

    if (this.maxFeePerGas < this.maxPriorityFeePerGas) {
      throw EthereumJSErrorWithoutCode(
        `maxFeePerGas cannot be less than maxPriorityFeePerGas (The total must be the larger of the two) (${this.errorStr()})`,
      )
    }

    EIP8141.validateStatic(this)

    this.gasLimit = EIP8141.getGasLimit(this)

    if (this.gasLimit * this.maxFeePerGas > MAX_INTEGER) {
      throw EthereumJSErrorWithoutCode(
        `gasLimit * maxFeePerGas cannot exceed MAX_INTEGER (2^256-1) (${this.errorStr()})`,
      )
    }

    const freeze = opts?.freeze ?? true
    if (freeze) {
      Object.freeze(this)
    }
  }

  /**
   * Checks if a tx type defining capability is active on the tx.
   * @param capability - Capability to check
   * @returns True if the capability is active
   */
  supports(capability: Capability) {
    return this.activeCapabilities.includes(capability)
  }

  /**
   * The gas paid for the bytes priced as calldata: the nonce fields, frame
   * data and signature list fields.
   * @returns Data gas
   */
  getDataGas(): bigint {
    return EIP8141.getDataGas(this)
  }

  /**
   * Returns the minimum of the priority fee left by the base fee and maxPriorityFeePerGas.
   * @param baseFee - Base fee retrieved from block
   * @returns Effective priority fee
   */
  getEffectivePriorityFee(baseFee: bigint): bigint {
    if (baseFee > this.maxFeePerGas) {
      throw EthereumJSErrorWithoutCode('Tx cannot pay baseFee')
    }

    const remainingFee = this.maxFeePerGas - baseFee

    return this.maxPriorityFeePerGas < remainingFee ? this.maxPriorityFeePerGas : remainingFee
  }

  /**
   * The up front amount the payer must have for this transaction to be valid.
   * Frame values are transferred by the frames and not included.
   * @param baseFee - The base fee of the block (will be set to 0 if not provided)
   * @returns Upfront cost
   */
  getUpfrontCost(baseFee: bigint = BIGINT_0): bigint {
    const inclusionFeePerGas =
      baseFee + this.maxPriorityFeePerGas < this.maxFeePerGas
        ? baseFee + this.maxPriorityFeePerGas
        : this.maxFeePerGas

    return this.gasLimit * inclusionFeePerGas
  }

  /**
   * The intrinsic execution gas: the base, per-frame, signature, value
   * transfer and nonce key costs, plus the calldata cost of the charged bytes.
   * @returns Intrinsic gas
   */
  getIntrinsicGas(): bigint {
    return EIP8141.getIntrinsicGas(this)
  }

  /**
   * `max(getIntrinsicGas(), calldata floor)`, excluding the frames' gas budgets.
   * @returns Minimum gas
   */
  getMinimumGasLimit(): bigint {
    const intrinsic = this.getIntrinsicGas()
    const floor = EIP8141.getFloorGas(this)

    return intrinsic > floor ? intrinsic : floor
  }

  /**
   * Frame transactions cannot create contracts.
   * @returns False
   */
  toCreationAddress(): boolean {
    return false
  }

  /**
   * Returns a Uint8Array Array of the raw Bytes of the frame transaction, in order.
   *
   * Format: `[chainId, nonceKeys, nonceSeq, sender, frames, signatures,
   * [maxPriorityFeePerGas, maxFeePerGas, maxFeePerBlobGas], blobVersionedHashes]`
   * @returns Raw values
   */
  raw(): TxValuesArray {
    return this.rawWithSignatures(EIP8141.signaturesToBytes(this.signatures))
  }

  /**
   * Returns the serialized encoding of the frame transaction.
   *
   * Format: `0x06 || rlp([chainId, nonceKeys, nonceSeq, sender, frames, signatures,
   * [maxPriorityFeePerGas, maxFeePerGas, maxFeePerBlobGas], blobVersionedHashes])`
   * @returns Serialized transaction
   */
  serialize(): Uint8Array {
    return EIP2718.serialize(this)
  }

  /**
   * Returns the serialized payload committed to by signatures: the
   * transaction with the signature bytes of every entry with an empty `msg`
   * elided.
   * @returns Serialized payload to sign
   */
  getMessageToSign(): Uint8Array {
    return EIP2718.serialize(
      this,
      this.rawWithSignatures(EIP8141.signaturesToBytes(this.signatures, true)),
    )
  }

  /**
   * Returns the canonical signature hash.
   * @returns Keccak hash of {@link Frame8141Tx.getMessageToSign}
   */
  getHashedMessageToSign(): Uint8Array {
    const keccakFunction = this.common.customCrypto.keccak256 ?? keccak_256
    return keccakFunction(this.getMessageToSign())
  }

  /**
   * Computes the transaction hash. Unlike other types this does not require
   * the transaction to be signed, as signatures are part of the payload.
   * @returns Keccak hash of the serialized transaction
   */
  public hash(): Uint8Array {
    const keccakFunction = this.common.customCrypto.keccak256 ?? keccak_256

    if (Object.isFrozen(this)) {
      this.cache.hash ??= keccakFunction(this.serialize())
      return this.cache.hash
    }

    return keccakFunction(this.serialize())
  }

  /**
   * Returns the canonical signature hash entries are validated against.
   * @returns Signature hash
   */
  public getMessageToVerifySignature(): Uint8Array {
    return this.getHashedMessageToSign()
  }

  /**
   * Frame transactions have no single sender public key.
   * @throws Always
   */
  public getSenderPublicKey(): Uint8Array {
    throw EthereumJSErrorWithoutCode(
      'Frame8141Tx has no sender public key, the sender is set explicitly',
    )
  }

  /**
   * Frame transactions are signed through signature list entries.
   * @throws Always, use {@link Frame8141Tx.addSignatures}
   */
  addSignature(): Frame8141Tx {
    throw EthereumJSErrorWithoutCode(
      'Frame8141Tx is signed through signature list entries, use addSignatures',
    )
  }

  /**
   * Replaces the signature list and returns a new transaction instance.
   * @param signatures - Signature list entries
   * @returns New `Frame8141Tx` holding the signatures
   */
  addSignatures(signatures: FrameSignatureData[] | FrameSignatureBytes[]): Frame8141Tx {
    return createFrame8141Tx(
      { ...this.toTxData(), signatures },
      { ...this.txOptions, common: this.common },
    )
  }

  /**
   * Returns an object with the JSON representation of the transaction
   * @returns JSON encoding of the transaction
   */
  toJSON(): JSONTx {
    return {
      type: bigIntToHex(BigInt(this.type)),
      chainId: bigIntToHex(this.chainId),
      nonceKeys: this.nonceKeys.map(bigIntToHex),
      nonce: bigIntToHex(this.nonce),
      sender: this.sender.toString(),
      frames: EIP8141.framesToJSON(this.frames),
      signatures: EIP8141.signaturesToJSON(this.signatures),
      gasLimit: bigIntToHex(this.gasLimit),
      maxPriorityFeePerGas: bigIntToHex(this.maxPriorityFeePerGas),
      maxFeePerGas: bigIntToHex(this.maxFeePerGas),
      maxFeePerBlobGas: bigIntToHex(this.maxFeePerBlobGas),
      blobVersionedHashes: this.blobVersionedHashes.map((hash) => bytesToHex(hash)),
      value: bigIntToHex(this.value),
      data: bytesToHex(this.data),
    }
  }

  /**
   * Returns the list of validation errors of the signature list entries.
   * @returns Array of validation error messages
   */
  getValidationErrors(): string[] {
    return EIP8141.getSignatureErrors(this, this.getHashedMessageToSign())
  }

  /**
   * @returns true if the transaction has no validation issues
   */
  isValid(): boolean {
    return this.getValidationErrors().length === 0
  }

  /**
   * Verifies the SECP256K1 and P256 signature list entries. ARBITRARY
   * entries are validated by frames and always pass.
   * @returns true if every entry is valid
   */
  verifySignature(): boolean {
    return this.isValid()
  }

  /**
   * Returns the explicit sender of the transaction.
   * @returns Sender {@link Address}
   */
  getSenderAddress(): Address {
    return this.sender
  }

  /**
   * Frame transactions are signed through signature list entries.
   * @throws Always, use {@link Frame8141Tx.addSignatures}
   */
  sign(): Frame8141Tx {
    throw EthereumJSErrorWithoutCode(
      'Frame8141Tx is signed through signature list entries, use addSignatures',
    )
  }

  /**
   * Indicates whether every signature list entry holds signature bytes.
   * @returns true if all entries are signed
   */
  public isSigned(): boolean {
    return this.signatures.every((entry) => entry.signature.length > 0)
  }

  /**
   * Return a compact error string representation of the object
   * @returns Error string
   */
  public errorStr() {
    let hash = ''
    try {
      hash = bytesToHex(this.hash())
    } catch {
      hash = 'error'
    }

    return `tx type=${this.type} hash=${hash} sender=${this.sender} nonce=${this.nonce} maxFeePerGas=${this.maxFeePerGas} maxPriorityFeePerGas=${this.maxPriorityFeePerGas}`
  }

  private rawWithSignatures(signatures: FrameSignatureBytes[]): TxValuesArray {
    return [
      bigIntToUnpaddedBytes(this.chainId),
      this.nonceKeys.map(bigIntToUnpaddedBytes),
      bigIntToUnpaddedBytes(this.nonce),
      this.sender.bytes,
      EIP8141.framesToBytes(this.frames),
      signatures,
      [
        bigIntToUnpaddedBytes(this.maxPriorityFeePerGas),
        bigIntToUnpaddedBytes(this.maxFeePerGas),
        bigIntToUnpaddedBytes(this.maxFeePerBlobGas),
      ],
      this.blobVersionedHashes,
    ]
  }

  private toTxData(): TxData {
    return {
      blobVersionedHashes: this.blobVersionedHashes,
      chainId: this.chainId,
      frames: EIP8141.framesToBytes(this.frames),
      maxFeePerBlobGas: this.maxFeePerBlobGas,
      maxFeePerGas: this.maxFeePerGas,
      maxPriorityFeePerGas: this.maxPriorityFeePerGas,
      nonce: this.nonce,
      nonceKeys: this.nonceKeys,
      sender: this.sender,
      signatures: EIP8141.signaturesToBytes(this.signatures),
    }
  }
}

function toAddress(value: AddressLike): Address {
  return value instanceof Address ? value : new Address(toBytes(value))
}

function toFrame(frame: FrameData | FrameBytes): Frame {
  if (Array.isArray(frame)) {
    const [mode, flags, target, limits, value, data] = frame

    if (!Array.isArray(limits) || limits.length !== 2) {
      throw EthereumJSErrorWithoutCode('Invalid EIP-8141 frame: limits must be a 2-item list')
    }

    return {
      mode: bytesToBigInt(mode),
      flags: bytesToBigInt(flags),
      target: target.length === 0 ? undefined : new Address(target),
      gasLimit: bytesToBigInt(limits[0]),
      stateGasLimit: bytesToBigInt(limits[1]),
      value: bytesToBigInt(value),
      data,
    }
  }

  const target =
    frame.target instanceof Address
      ? frame.target
      : toBytes(frame.target ?? undefined).length === 0
        ? undefined
        : new Address(toBytes(frame.target ?? undefined))

  return {
    mode: bytesToBigInt(toBytes(frame.mode)),
    flags: bytesToBigInt(toBytes(frame.flags)),
    target,
    gasLimit: bytesToBigInt(toBytes(frame.gasLimit)),
    stateGasLimit: bytesToBigInt(toBytes(frame.stateGasLimit)),
    value: bytesToBigInt(toBytes(frame.value)),
    data: toBytes(frame.data),
  }
}

function toFrameSignature(entry: FrameSignatureData | FrameSignatureBytes): FrameSignature {
  if (Array.isArray(entry)) {
    const [scheme, signer, msg, signature] = entry

    return { scheme: bytesToBigInt(scheme), signer, msg, signature }
  }

  return {
    scheme: bytesToBigInt(toBytes(entry.scheme)),
    signer: toBytes(entry.signer),
    msg: toBytes(entry.msg),
    signature: toBytes(entry.signature),
  }
}
