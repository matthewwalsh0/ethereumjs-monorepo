import {
  Address,
  EthereumJSErrorWithoutCode,
  concatBytes,
  setLengthLeft,
  toBytes,
} from '@ethereumjs/util'

import { FrameMode } from '../types.ts'

import { PROTOCOL_VERIFIER_GAS } from './constants.ts'

import type { FrameData, ProofFrameData } from '../types.ts'

// Warm access charge of the verifier at proof frame entry (EIP-2929)
const WARM_ACCESS_GAS = 100

/**
 * Returns the gas cost of a protocol verifier.
 * @param verifier - Verifier address
 * @returns Gas cost, or undefined if the address is not a protocol verifier
 */
export function getProtocolVerifierGas(verifier: string): number | undefined {
  return PROTOCOL_VERIFIER_GAS[verifier.toLowerCase()]
}

/**
 * Builds a PROOF frame with `data = key || msg || proof`.
 *
 * Pass the proof length instead of the proof to build a zero-filled
 * placeholder, compute the signature hash and later insert the proofs with
 * {@link Frame8141Tx.withProofs}.
 *
 * The execution gas budget defaults to the protocol verifier gas plus the
 * warm access of the verifier.
 *
 * @throws If the key is not 32 bytes (or a 20-byte address) or `msg` is not 32 bytes
 * @throws If no gas limit is given for a contract verifier
 */
export function createProofFrame({
  gasLimit,
  key,
  msg,
  proof,
  verifier,
}: ProofFrameData): FrameData {
  const target = verifier instanceof Address ? verifier : new Address(toBytes(verifier))
  const keyBytes = toBytes(key)
  const msgBytes = msg === undefined ? new Uint8Array(32) : toBytes(msg)

  if (keyBytes.length !== 20 && keyBytes.length !== 32) {
    throw EthereumJSErrorWithoutCode('Proof frame key must be 32 bytes or a 20-byte address')
  }

  if (msgBytes.length !== 32) {
    throw EthereumJSErrorWithoutCode('Proof frame msg must be 32 bytes')
  }

  const verifierGas = getProtocolVerifierGas(target.toString())

  if (gasLimit === undefined && verifierGas === undefined) {
    throw EthereumJSErrorWithoutCode('Proof frame gas limit is required for contract verifiers')
  }

  return {
    mode: FrameMode.Proof,
    target,
    gasLimit: gasLimit ?? verifierGas! + WARM_ACCESS_GAS,
    data: concatBytes(
      setLengthLeft(keyBytes, 32),
      msgBytes,
      typeof proof === 'number' ? new Uint8Array(proof) : toBytes(proof),
    ),
  }
}
