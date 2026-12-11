import { RLP } from '@ethereumjs/rlp'
import {
  Address,
  BIGINT_0,
  EthereumJSErrorWithoutCode,
  bigIntToHex,
  bigIntToUnpaddedBytes,
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  toBytes,
} from '@ethereumjs/util'
import { keccak_256 } from '@noble/hashes/sha3.js'

import * as EIP2718 from '../capabilities/eip2718.ts'
import * as EIP8141 from '../capabilities/eip8141.ts'
import { paramsTx } from '../params.ts'
import { FrameMode, TransactionType } from '../types.ts'
import { getCommon, txTypeBytes, valueOverflowCheck } from '../util/internal.ts'

import { createFrame8141Tx } from './constructors.ts'

import type { Common } from '@ethereumjs/common'
import type { AddressLike, BytesLike } from '@ethereumjs/util'
import type {
  TxData as AllTypesTxData,
  TxValuesArray as AllTypesTxValuesArray,
  Capability,
  Frame,
  FrameBytes,
  FrameClaim,
  FrameData,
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
 * Typed transaction executed as a sequence of frames that prove claims,
 * validate, pay for and perform the sender's calls.
 *
 * Signatures are carried by PROOF frames instead of `v`, `r` and `s`.
 *
 * - TransactionType: 6
 * - EIP: [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)
 */
export class Frame8141Tx implements TransactionInterface<typeof TransactionType.FrameEIP8141> {
  public type = TransactionType.FrameEIP8141

  // Tx data part (part of the RLP)
  public readonly chainId: bigint
  public readonly nonce: bigint
  public readonly sender: Address
  public readonly frames: Frame[]
  /** The maximum total fee in wei covering execution, state and blob gas */
  public readonly maxFee: bigint
  public readonly maxPriorityFeePerGas: bigint
  public readonly blobVersionedHashes: Uint8Array[]

  /** `max_gas`, derived from the frames, see {@link EIP8141.getMaxGas} */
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
      maxFee,
      maxPriorityFeePerGas,
      nonce,
      nonceKeys,
      sender,
    } = txData

    if (chainId !== undefined && bytesToBigInt(toBytes(chainId)) !== this.common.chainId()) {
      throw EthereumJSErrorWithoutCode(
        `Common chain ID ${this.common.chainId()} not matching the derived chain ID ${chainId}`,
      )
    }

    if (sender === undefined) {
      throw EthereumJSErrorWithoutCode('EIP-8141 frame transaction requires a sender')
    }

    if (nonceKeys !== undefined && nonceKeys.length > 0) {
      throw EthereumJSErrorWithoutCode(
        'Invalid EIP-8141 frame transaction: nonce keys are reserved and must be empty',
      )
    }

    this.chainId = this.common.chainId()
    this.nonce = bytesToBigInt(toBytes(nonce))
    this.sender = toAddress(sender)
    this.frames = (frames ?? []).map(toFrame)
    this.maxFee = bytesToBigInt(toBytes(maxFee))
    this.maxPriorityFeePerGas = bytesToBigInt(toBytes(maxPriorityFeePerGas))
    this.blobVersionedHashes = (blobVersionedHashes ?? []).map((hash) => toBytes(hash))

    valueOverflowCheck({
      maxFee: this.maxFee,
      maxPriorityFeePerGas: this.maxPriorityFeePerGas,
      ...Object.fromEntries(
        this.frames.map((frame, index) => [`frames[${index}].value`, frame.value]),
      ),
    })

    valueOverflowCheck({ nonce: this.nonce }, 64, true)

    for (const frame of this.frames) {
      EIP8141.validateFrameValues(frame)
    }

    EIP8141.validateStatic(this)

    this.gasLimit = EIP8141.getMaxGas(this)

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
   * The gas paid for the frame data, with proofs priced at the floor rate.
   * @returns Data gas
   */
  getDataGas(): bigint {
    return EIP8141.getDataGas(this)
  }

  /**
   * `max_gas`: the gas the payer is charged for in the worst case.
   * @returns Maximum gas, equal to {@link Frame8141Tx.gasLimit}
   */
  getMaxGas(): bigint {
    return this.gasLimit
  }

  /**
   * The calldata floor, matching the geth devnet: the mandatory costs plus 64 gas per frame data byte.
   * @returns Floor gas
   */
  getFloorGas(): bigint {
    return EIP8141.getFloorGas(this)
  }

  /**
   * The fee required to cover `max_gas` and the blob gas at the given base fees.
   * The transaction is invalid in a block whose required fee exceeds `maxFee`.
   * @param baseFee - Base fee per gas of the block
   * @param blobBaseFee - Blob base fee of the block
   * @returns Required max fee
   */
  getRequiredMaxFee(baseFee: bigint, blobBaseFee: bigint = BIGINT_0): bigint {
    return this.gasLimit * baseFee + this.getBlobGas() * blobBaseFee
  }

  /**
   * The priority fee per gas observed through `GASPRICE` above the base fee.
   * @param baseFee - Base fee retrieved from block
   * @param blobBaseFee - Blob base fee of the block
   * @returns Effective priority fee per gas
   */
  getEffectivePriorityFee(baseFee: bigint, blobBaseFee: bigint = BIGINT_0): bigint {
    return this.getMaxPriorityFee(baseFee, blobBaseFee) / this.gasLimit
  }

  /**
   * The amount (`max_cost`) collected from the payer on approval, at most `maxFee`.
   * Frame values are transferred by the frames and not included.
   * @param baseFee - The base fee of the block (will be set to 0 if not provided)
   * @param blobBaseFee - The blob base fee of the block
   * @returns Upfront cost
   */
  getUpfrontCost(baseFee: bigint = BIGINT_0, blobBaseFee: bigint = BIGINT_0): bigint {
    return (
      this.getRequiredMaxFee(baseFee, blobBaseFee) + this.getMaxPriorityFee(baseFee, blobBaseFee)
    )
  }

  /**
   * The intrinsic execution gas: the base and per-frame costs, the frame
   * data cost and the value transfer costs.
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
    const floor = this.getFloorGas()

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
   * Format: `[chainId, nonceKeys, nonce, sender, frames, [maxFee,
   * maxPriorityFeePerGas], blobVersionedHashes]`
   * @returns Raw values
   */
  raw(): TxValuesArray {
    return this.rawWithFrames(EIP8141.framesToBytes(this.frames))
  }

  /**
   * Returns the serialized encoding of the frame transaction.
   *
   * Format: `0x06 || rlp([chainId, nonceKeys, nonce, sender, frames, [maxFee,
   * maxPriorityFeePerGas], blobVersionedHashes])`
   * @returns Serialized transaction
   */
  serialize(): Uint8Array {
    return EIP2718.serialize(this)
  }

  /**
   * Returns the serialized payload committed to by the signature hash: the
   * transaction with the data of every proof frame replaced by `[claim, len(proof)]`.
   * @returns Serialized payload to sign
   */
  getMessageToSign(): Uint8Array {
    return EIP2718.serialize(this, this.rawWithFrames(EIP8141.framesToBytes(this.frames, true)))
  }

  /**
   * Returns the canonical signature hash (transaction parameter `0x08`). Proofs are
   * elided, so it only depends on their lengths.
   * @returns Keccak hash of {@link Frame8141Tx.getMessageToSign}
   */
  getHashedMessageToSign(): Uint8Array {
    return this.keccak(this.getMessageToSign())
  }

  /**
   * Alias of {@link Frame8141Tx.getHashedMessageToSign}.
   * @returns Canonical signature hash
   */
  sigHash(): Uint8Array {
    return this.getHashedMessageToSign()
  }

  /**
   * Computes the transaction hash binding the signature hash to the proofs:
   * `keccak(0x06 || rlp([sig_hash, keccak(keccak(proof_0) || ...)]))`.
   * @returns Transaction hash
   */
  public hash(): Uint8Array {
    if (Object.isFrozen(this)) {
      this.cache.hash ??= this.computeHash()
      return this.cache.hash
    }

    return this.computeHash()
  }

  /**
   * Returns the canonical signature hash claims are resolved against.
   * @returns Signature hash
   */
  public getMessageToVerifySignature(): Uint8Array {
    return this.getHashedMessageToSign()
  }

  /**
   * Returns the claims of the proof frames, with a zero `msg` resolved to the
   * signature hash.
   * @returns Claims in frame order
   */
  getClaims(): FrameClaim[] {
    return EIP8141.getClaims(this, this.getHashedMessageToSign())
  }

  /**
   * Returns the proofs of the proof frames.
   * @returns Proofs in frame order
   */
  getProofs(): Uint8Array[] {
    return EIP8141.getProofs(this.frames)
  }

  /**
   * Replaces the proofs of the proof frames and returns a new transaction.
   * Each proof must keep the length of the proof it replaces, so the
   * signature hash is unchanged.
   * @param proofs - One proof per proof frame, in frame order
   * @returns New `Frame8141Tx` holding the proofs
   * @throws If the number or the length of the proofs does not match
   */
  withProofs(proofs: BytesLike[]): Frame8141Tx {
    const current = this.getProofs()

    if (proofs.length !== current.length) {
      throw EthereumJSErrorWithoutCode(
        `Expected ${current.length} proofs, one per proof frame, got ${proofs.length}`,
      )
    }

    let index = 0

    const frames = this.frames.map((frame): FrameData => {
      if (frame.mode !== BigInt(FrameMode.Proof)) {
        return frame
      }

      const proof = toBytes(proofs[index])

      if (proof.length !== current[index].length) {
        throw EthereumJSErrorWithoutCode(
          `Proof ${index} must be ${current[index].length} bytes, got ${proof.length}`,
        )
      }

      index++

      return { ...frame, data: concatBytes(frame.data.subarray(0, 64), proof) }
    })

    return createFrame8141Tx(
      { ...this.toTxData(), frames },
      { ...this.txOptions, common: this.common },
    )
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
   * Frame transactions are signed through proof frames.
   * @throws Always, use {@link Frame8141Tx.withProofs}
   */
  addSignature(): Frame8141Tx {
    throw EthereumJSErrorWithoutCode('Frame8141Tx is signed through proof frames, use withProofs')
  }

  /**
   * Returns an object with the JSON representation of the transaction
   * @returns JSON encoding of the transaction
   */
  toJSON(): JSONTx {
    return {
      type: bigIntToHex(BigInt(this.type)),
      chainId: bigIntToHex(this.chainId),
      nonce: bigIntToHex(this.nonce),
      sender: this.sender.toString(),
      frames: EIP8141.framesToJSON(this.frames),
      gasLimit: bigIntToHex(this.gasLimit),
      maxFee: bigIntToHex(this.maxFee),
      maxPriorityFeePerGas: bigIntToHex(this.maxPriorityFeePerGas),
      blobVersionedHashes: this.blobVersionedHashes.map((hash) => bytesToHex(hash)),
      value: bigIntToHex(this.value),
      data: bytesToHex(this.data),
    }
  }

  /**
   * Returns the errors of claims proven by the SECP256K1 and P256 protocol
   * verifiers. Other verifiers are not checked.
   * @returns Array of validation error messages
   */
  getValidationErrors(): string[] {
    return EIP8141.getClaimErrors(this, this.getHashedMessageToSign())
  }

  /**
   * @returns true if the transaction has no validation issues
   */
  isValid(): boolean {
    return this.getValidationErrors().length === 0
  }

  /**
   * Verifies the claims of the SECP256K1 and P256 protocol verifiers.
   * @returns true if every checked claim holds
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
   * Frame transactions are signed through proof frames.
   * @throws Always, use {@link Frame8141Tx.withProofs}
   */
  sign(): Frame8141Tx {
    throw EthereumJSErrorWithoutCode('Frame8141Tx is signed through proof frames, use withProofs')
  }

  /**
   * Indicates whether every proof frame holds a proof that is not a zero-filled placeholder.
   * @returns true if all proofs are set
   */
  public isSigned(): boolean {
    return this.getProofs().every((proof) => proof.some((byte) => byte !== 0))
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

    return `tx type=${this.type} hash=${hash} sender=${this.sender} nonce=${this.nonce} maxFee=${this.maxFee} maxPriorityFeePerGas=${this.maxPriorityFeePerGas}`
  }

  private computeHash(): Uint8Array {
    const witnessHash = EIP8141.getWitnessHash(this.frames, (msg) => this.keccak(msg))

    return this.keccak(
      concatBytes(txTypeBytes(this.type), RLP.encode([this.getHashedMessageToSign(), witnessHash])),
    )
  }

  private getBlobGas(): bigint {
    return BigInt(this.blobVersionedHashes.length) * this.common.param('frameTxGasPerBlob')
  }

  private getMaxPriorityFee(baseFee: bigint, blobBaseFee: bigint): bigint {
    const tip = this.maxPriorityFeePerGas * this.gasLimit
    const available = this.maxFee - this.getRequiredMaxFee(baseFee, blobBaseFee)

    if (available < BIGINT_0) {
      return BIGINT_0
    }

    return tip < available ? tip : available
  }

  private keccak(msg: Uint8Array): Uint8Array {
    return (this.common.customCrypto.keccak256 ?? keccak_256)(msg)
  }

  private rawWithFrames(frames: FrameBytes[]): TxValuesArray {
    return [
      bigIntToUnpaddedBytes(this.chainId),
      [],
      bigIntToUnpaddedBytes(this.nonce),
      this.sender.bytes,
      frames,
      [bigIntToUnpaddedBytes(this.maxFee), bigIntToUnpaddedBytes(this.maxPriorityFeePerGas)],
      this.blobVersionedHashes,
    ]
  }

  private toTxData(): TxData {
    return {
      blobVersionedHashes: this.blobVersionedHashes,
      chainId: this.chainId,
      frames: this.frames,
      maxFee: this.maxFee,
      maxPriorityFeePerGas: this.maxPriorityFeePerGas,
      nonce: this.nonce,
      sender: this.sender,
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

    if (Array.isArray(data)) {
      throw EthereumJSErrorWithoutCode('Invalid EIP-8141 frame: data must be bytes')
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
