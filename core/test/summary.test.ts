import { describe, expect, it } from 'vitest'
import { CEILING_LABELS, OUTCOME_LIGHT, WORDING, summarize, wordingKey } from '../src/index.js'
import { corpus } from './corpus.js'
import { vectorVerdict } from './vector-verdict.js'

/** The words every surface prints, held to the light they sit beside. */
describe('a verdict in plain words', () => {
  it('says "Verified" on green alone, and names what was proven (vector 100)', async () => {
    expect(summarize(await vectorVerdict('100-jpeg-registry-green-timestamped'))).toMatchObject({
      light: 'green', headline: 'Verified', reasons: [{ label: 'sealed in the TEE' }]
    })
  })

  it('gives the reasons that hold an authentic file at amber (vector 54)', async () => {
    const s = summarize(await vectorVerdict('54-jpeg-registry-green'))
    expect(s).toMatchObject({ light: 'amber', headline: 'Intact, not fully proven' })
    expect(s.reasons.map((r) => r.label)).toEqual(['integrity not proven', 'no trusted time'])
  })

  it('never says "this file" about a capture judged from its proof alone', async () => {
    for (const name of ['100-jpeg-registry-green-timestamped', '54-jpeg-registry-green', '44-jpeg-attestation-revoked-before-capture', '11-jpeg-pixels-edited']) {
      expect(summarize(await vectorVerdict(name), 'capture').sentence, name).not.toMatch(/this file/i)
    }
  })

  it('has a sentence for every label that can set a ceiling', () => {
    expect(CEILING_LABELS.filter((label) => !(label in WORDING.reasons))).toEqual([])
  })

  // The words and the colour are read together, so they must agree on every
  // verdict the corpus can produce — and none may lack its words.
  it('agrees with its light on every file in the corpus', async () => {
    const { names, kinds } = corpus()
    const files = names.filter((n) => kinds[n] === 'file' || kinds[n] === 'container')
    expect(files.length).toBeGreaterThan(0)
    for (const name of files) {
      const v = await vectorVerdict(name)
      expect(WORDING.file[wordingKey(v)], name).toBeDefined()
      const { light, headline } = summarize(v)
      expect(headline === 'Verified', name).toBe(light === 'green')
      expect(headline === 'Do not trust it', name).toBe(light === 'red')
    }
  })

  it('has words for every light an outcome can be lowered to', () => {
    for (const [outcome, cap] of Object.entries(OUTCOME_LIGHT)) {
      const lower = { green: ['amber', 'red'], amber: ['red'], red: [], grey: [] }[cap]
      for (const light of lower) expect(WORDING.file, `${outcome}.${light}`).toHaveProperty([`${outcome}.${light}`])
    }
  })
})
