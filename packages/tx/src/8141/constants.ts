import type { PrefixedHexString } from '@ethereumjs/util'

/** Protocol verifier of secp256k1 claims, `key` = signer address, `proof` = `v || r || s` */
export const SECP256K1_VERIFIER: PrefixedHexString = '0x00000000000000000000000000000000000081a1'

/** Protocol verifier of P-256 claims, `key` = public key address, `proof` = `r || s || qx || qy` */
export const P256_VERIFIER: PrefixedHexString = '0x00000000000000000000000000000000000081a2'

/** Protocol verifier of leanSPHINCS claims, `key` = public key, `proof` = signature (7740 bytes) */
export const LEANSPHINCS_VERIFIER: PrefixedHexString = '0x00000000000000000000000000000000000081a3'

/** PoC protocol verifier of ML-DSA-44 claims, `key` = keccak256(pk), `proof` = `pk || signature` */
export const MLDSA44_VERIFIER: PrefixedHexString = '0x00000000000000000000000000000000000081a4'

/** PoC protocol verifier of SLH-DSA-SHA2-128s claims, `key` = public key, `proof` = signature */
export const SLHDSA_VERIFIER: PrefixedHexString = '0x00000000000000000000000000000000000081a5'

export const SECP256K1_VERIFIER_GAS = 3000
export const P256_VERIFIER_GAS = 6900
export const LEANSPHINCS_VERIFIER_GAS = 13200
export const MLDSA44_VERIFIER_GAS = 4500
export const SLHDSA_VERIFIER_GAS = 30000

/** Gas cost of each protocol verifier, keyed by lowercase address. */
export const PROTOCOL_VERIFIER_GAS: Readonly<Record<string, number>> = {
  [SECP256K1_VERIFIER]: SECP256K1_VERIFIER_GAS,
  [P256_VERIFIER]: P256_VERIFIER_GAS,
  [LEANSPHINCS_VERIFIER]: LEANSPHINCS_VERIFIER_GAS,
  [MLDSA44_VERIFIER]: MLDSA44_VERIFIER_GAS,
  [SLHDSA_VERIFIER]: SLHDSA_VERIFIER_GAS,
}

/** VERIFY frames targeting this contract check the transaction expiry. */
export const EXPIRY_VERIFIER: PrefixedHexString = '0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf'

/** Selector of the default code set-delegate operation, followed by the 20-byte delegate. */
export const SET_DELEGATE_SELECTOR: PrefixedHexString = '0xca5eb5e1'
