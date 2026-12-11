import { RLP } from '@ethereumjs/rlp'
import {
  EthereumJSErrorWithoutCode,
  bytesToBigInt,
  bytesToHex,
  equalsBytes,
  validateNoLeadingZeroes,
} from '@ethereumjs/util'

import { TransactionType } from '../types.ts'
import { txTypeBytes, validateNotArray } from '../util/internal.ts'

import { Frame8141Tx } from './tx.ts'

import type { TxOptions } from '../types.ts'
import type { TxData, TxValuesArray } from './tx.ts'

/**
 * Instantiate an EIP-8141 frame transaction from a plain data object.
 *
 * `chainId` defaults from {@link TxOptions.common} when omitted.
 *
 * @throws If EIP-8141 is not activated on the common
 * @throws If fee, value or nonce fields overflow
 * @throws If any static constraint of the transaction is violated
 */
export function createFrame8141Tx(txData: TxData, opts: TxOptions = {}) {
  return new Frame8141Tx(txData, opts)
}

/**
 * Instantiate an EIP-8141 frame transaction from devp2p byte-array encoding.
 *
 * Format: `[chainId, nonceKeys, nonce, sender, frames, [maxFee,
 * maxPriorityFeePerGas], blobVersionedHashes]`
 *
 * @throws If the values array length is not 7
 * @throws If list fields are not lists or scalar fields are lists
 * @throws If numeric fields contain leading zeroes
 * @throws If constructor validation fails (see {@link createFrame8141Tx})
 */
export function createFrame8141TxFromBytesArray(values: TxValuesArray, opts: TxOptions = {}) {
  if (values.length !== 7) {
    throw EthereumJSErrorWithoutCode('Invalid EIP-8141 transaction. Only expecting 7 values.')
  }

  const [chainId, nonceKeys, nonce, sender, frames, fees, blobVersionedHashes] = values

  validateNotArray({ chainId, nonce, sender })

  for (const [name, value] of Object.entries({ blobVersionedHashes, fees, frames, nonceKeys })) {
    if (!Array.isArray(value)) {
      throw EthereumJSErrorWithoutCode(`Invalid EIP-8141 transaction: ${name} must be a list`)
    }
  }

  if (fees.length !== 2) {
    throw EthereumJSErrorWithoutCode('Invalid EIP-8141 transaction: fees must hold 2 values')
  }

  const [maxFee, maxPriorityFeePerGas] = fees

  validateNoLeadingZeroes({ chainId, nonce, maxFee, maxPriorityFeePerGas })

  for (const [index, frame] of frames.entries()) {
    if (!Array.isArray(frame) || frame.length !== 6) {
      throw EthereumJSErrorWithoutCode(`Invalid EIP-8141 frame ${index}: expected 6 values`)
    }

    const [mode, flags, , limits, value] = frame

    validateNoLeadingZeroes({
      mode,
      flags,
      value,
      ...(Array.isArray(limits) ? { gasLimit: limits[0], stateGasLimit: limits[1] } : {}),
    })
  }

  return new Frame8141Tx(
    {
      chainId: bytesToBigInt(chainId),
      nonceKeys,
      nonce,
      sender,
      frames,
      maxFee,
      maxPriorityFeePerGas,
      blobVersionedHashes,
    },
    opts,
  )
}

/**
 * Instantiate an EIP-8141 frame transaction from RLP-serialized bytes.
 *
 * Format: `0x06 || rlp([chainId, nonceKeys, nonce, sender, frames, [maxFee,
 * maxPriorityFeePerGas], blobVersionedHashes])`
 *
 * @throws If the leading type byte is not `0x06`
 * @throws If RLP decode result is not an array
 * @throws If decoded values fail {@link createFrame8141TxFromBytesArray} checks
 */
export function createFrame8141TxFromRLP(serialized: Uint8Array, opts: TxOptions = {}) {
  if (equalsBytes(serialized.subarray(0, 1), txTypeBytes(TransactionType.FrameEIP8141)) === false) {
    throw EthereumJSErrorWithoutCode(
      `Invalid serialized tx input: not an EIP-8141 transaction (wrong tx type, expected: ${
        TransactionType.FrameEIP8141
      }, received: ${bytesToHex(serialized.subarray(0, 1))}`,
    )
  }

  const values = RLP.decode(serialized.subarray(1))

  if (!Array.isArray(values)) {
    throw EthereumJSErrorWithoutCode('Invalid serialized tx input: must be array')
  }

  return createFrame8141TxFromBytesArray(values as TxValuesArray, opts)
}
