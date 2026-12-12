import { describe, expect, it } from 'vitest'

import { createCsv } from './csv'

describe('createCsv', () => {
  it('quotes CSV values and neutralizes spreadsheet formulas', () => {
    expect(createCsv(['name', 'message'], [['=1+1', 'a,"b"']])).toBe(
      '\uFEFF"name","message"\r\n"\'=1+1","a,""b"""'
    )
  })
})
