import type { Outcome, Verdict } from './verify.js'
import { ceilingLabels } from './ceiling.js'

/**
 * A verdict in the words of somebody who has not read the specification: the
 * light, a short headline, one sentence and the reasons that hold the light
 * below green. It decides nothing — `verify` did — and never replaces §8's
 * words, which every surface prints beside it.
 *
 * It lives in the core because each surface used to keep its own copy, and the
 * copies drifted: one outcome read "No" on a page and "Careful" on another, and
 * a label that set the ceiling was named here and missing there. `WORDING` is
 * plain data, so a surface that is not JavaScript can read the same words.
 */
export type Light = 'green' | 'amber' | 'red' | 'grey'
/** What the verdict is about: a file, or a capture's proof judged without its file. */
export type Subject = 'file' | 'capture'

/** The light each outcome allows at most (§8). A cap and not the answer: §7's ceiling can only lower it. */
export const OUTCOME_LIGHT: Record<Outcome, Light> = {
  authentic: 'green',
  verified_clip: 'amber',
  frames_not_compared: 'amber',
  tampered: 'red',
  nested_proof: 'red',
  corrupted_proof: 'red',
  no_proof_found: 'grey',
  unsupported_format_version: 'grey'
}
const STRICTNESS: Partial<Record<Light, number>> = { green: 0, amber: 1, red: 2 }

/** The stricter of the outcome's cap and the §7 ceiling. Grey outcomes stop before §7 and stay grey. */
export const verdictLight = (v: Verdict): Light => {
  const cap = OUTCOME_LIGHT[v.outcome]
  const ceiling = v.level?.ceiling
  if (ceiling === undefined || STRICTNESS[cap] === undefined) return cap
  return STRICTNESS[ceiling]! > STRICTNESS[cap]! ? ceiling : cap
}

export interface Words { headline: string, sentence: string }

/**
 * Keyed by outcome, and by `outcome.light` where the ceiling lowered it. Every
 * red one opens with "Do not trust it", and "Verified" belongs to green alone.
 */
const FILE = {
  authentic: { headline: 'Verified', sentence: 'This file has not changed since it was sealed at capture, and what vouches for the seal checks out.' },
  'authentic.amber': { headline: 'Intact, not fully proven', sentence: 'This file has not changed since it was sealed, but part of what vouches for the seal is not proven.' },
  'authentic.red': { headline: 'Do not trust it', sentence: 'The file has not changed since it was sealed, but a key behind the seal was revoked.' },
  verified_clip: { headline: 'Part of a longer recording', sentence: 'These are signed frames of a longer recording, not the whole of it.' },
  'verified_clip.not_read': { headline: 'Part of a longer recording', sentence: 'Some segments of this recording are signed, and their frames were not compared with this file.' },
  'verified_clip.red': { headline: 'Do not trust it', sentence: 'A key behind the seal was revoked.' },
  frames_not_compared: { headline: 'Cannot tell', sentence: 'The proof is genuine, but nothing shows these frames are the ones it signed.' },
  'frames_not_compared.red': { headline: 'Do not trust it', sentence: 'A key behind the seal was revoked.' },
  tampered: { headline: 'Do not trust it', sentence: 'This file, or its proof, changed after it was sealed.' },
  nested_proof: { headline: 'Do not trust it', sentence: 'A sealed file was sealed a second time, and the outer seal cannot be trusted.' },
  corrupted_proof: { headline: 'Do not trust it', sentence: 'Its proof is damaged and cannot be read, so nothing about it could be confirmed.' },
  no_proof_found: { headline: 'No proof found', sentence: 'This file carries no proof. That does not make it false: it means there is nothing here to check.' },
  'no_proof_found.unreadable': { headline: 'No proof found', sentence: 'This file carries no proof that can be read here.' },
  'no_proof_found.source': { headline: 'No proof of its own', sentence: 'Its Content Credentials carry the proof of the capture this file was made from.' },
  unsupported_format_version: { headline: 'Cannot read this proof', sentence: 'It uses a version of the format this verifier does not know.' }
} satisfies Record<string, Words>
export type WordingKey = keyof typeof FILE

/** Only what a proof on its own can say, and never "this file": no file was given. */
const CAPTURE: Partial<Record<WordingKey, Words>> = {
  authentic: { headline: 'Verified', sentence: 'The proof of this capture checks out. An unaltered original gets this result.' },
  'authentic.amber': { headline: 'Genuine, not fully proven', sentence: 'The proof of this capture is genuine, but part of what vouches for it is not proven. An unaltered original gets this result.' },
  'authentic.red': { headline: 'Do not trust it', sentence: 'A key behind the seal of this capture was revoked.' },
  tampered: { headline: 'Do not trust it', sentence: 'The proof of this capture does not hold: its signature does not match what it says.' },
  corrupted_proof: { headline: 'Do not trust it', sentence: 'The proof of this capture is damaged and cannot be read.' },
  no_proof_found: { headline: 'No readable proof', sentence: 'What is held for this capture is not a proof that can be read here.' }
}

/** The labels that can set a ceiling (`ceilingLabels`), each in one plain sentence. */
const REASONS: Record<string, string> = {
  'key revoked': 'The key that sealed it was revoked.',
  'attestation key revoked': 'A certificate that vouched for the phone\'s key was revoked.',
  'origin not hardware-attested': 'Nothing proves the key was kept in the phone\'s secure hardware.',
  'key not in transparency log': 'The key that sealed it is not in a transparency log.',
  'log not trusted': 'Its key is in a transparency log that is not trusted here.',
  'capture time not declared': 'The proof does not say when it was taken.',
  'registered after the declared capture': 'Its key was registered after the time the phone declares.',
  'registered after the trusted time': 'Its key was registered after it was taken.',
  'revocation not checked': 'Whether its key was revoked could not be checked.',
  'chain revocation not checked': 'Whether the phone\'s certificates were revoked could not be checked.',
  'attestation chain expired, capture time not proven': 'The phone\'s certificates have expired, and nothing proves it was taken before that.',
  'attestation app not admitted': 'The app that sealed it is not one the log admits.',
  'attestation app not checked': 'Which app sealed it could not be checked.',
  'inconsistent claim': 'The phone claims more protection than its evidence proves.',
  'integrity failed': 'The phone failed its integrity check.',
  'integrity not proven': 'Nothing proves the phone\'s software was intact.',
  'presentation differs': 'It is not displayed the way it was signed.',
  'timing differs': 'Its frames are not timed the way they were signed.',
  'no trusted time': 'Only the phone\'s own clock says when it was taken.',
  'sealed in secure hardware': 'Sealed with a key kept in the phone\'s secure hardware.',
  'sealed in the TEE': 'Sealed with a key kept in the phone\'s secure hardware.',
  'sealed in the Secure Enclave (app-attested)': 'Sealed with a key kept in the phone\'s secure hardware.'
}

export const WORDING = { file: FILE as Record<WordingKey, Words>, capture: CAPTURE, reasons: REASONS, outcome_light: OUTCOME_LIGHT }

/** Which entry of `WORDING` a verdict reads. */
export const wordingKey = (v: Verdict): WordingKey => {
  const light = verdictLight(v)
  if (light !== OUTCOME_LIGHT[v.outcome]) return `${v.outcome}.${light}` as WordingKey
  if (v.outcome === 'verified_clip' && v.content?.recomputed !== true) return 'verified_clip.not_read'
  if (v.outcome === 'no_proof_found') {
    if (v.proof_source?.kind === 'c2pa' && v.proof_source.depth > 0) return 'no_proof_found.source'
    // §8: a payload that is there and is not a proof is *no proof found* too.
    if (v.reason !== undefined && v.reason !== 'no trailer and no sidecar') return 'no_proof_found.unreadable'
  }
  return v.outcome
}

export interface Reason { label: string, plain: string }
export interface Summary extends Words {
  light: Light
  /** The labels that set the ceiling, in §7's order, each with its sentence. */
  reasons: Reason[]
}

export const summarize = (v: Verdict, subject: Subject = 'file'): Summary => {
  const key = wordingKey(v)
  const words = (subject === 'capture' ? CAPTURE[key] : undefined) ?? WORDING.file[key]
  return {
    ...words,
    light: verdictLight(v),
    reasons: ceilingLabels(v).map((label) => ({ label, plain: REASONS[label] ?? label }))
  }
}
