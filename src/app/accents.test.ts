import { describe, expect, it } from 'vitest'
import { ACCENTS } from './accents'

const lum = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}
const ratio = (a: string, b: string) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p)
  return (x + 0.05) / (y + 0.05)
}

describe('accent colours', () => {
  for (const a of ACCENTS) {
    it(`${a.label}: white text is readable and it stands out on every surface`, () => {
      expect(ratio('#ffffff', a.color)).toBeGreaterThanOrEqual(4.5)
      for (const surface of ['#121214', '#18181b', '#1c1c20', '#222226']) expect(ratio(a.color, surface)).toBeGreaterThanOrEqual(3)
      for (const surface of ['#f7f7f8', '#ffffff']) expect(ratio(a.color, surface)).toBeGreaterThanOrEqual(3)
    })
  }
})
