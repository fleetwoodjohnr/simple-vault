/** The highlight colours on offer. Each works in both themes: white text on it is at least 4.5:1 and
 *  it stands out by at least 3:1 on every dark surface, so one value serves light and dark
 *  (checked by accents.test.ts). The first is the default. */
export const ACCENTS = [
  { id: 'emerald', label: 'Emerald', color: '#0b8159' },
  { id: 'teal', label: 'Teal', color: '#0e7e7a' },
  { id: 'blue', label: 'Blue', color: '#206be3' },
  { id: 'indigo', label: 'Indigo', color: '#6761da' },
  { id: 'violet', label: 'Violet', color: '#8456d5' },
  { id: 'rose', label: 'Rose', color: '#d52954' },
  { id: 'amber', label: 'Amber', color: '#ad5b09' },
  { id: 'slate', label: 'Slate', color: '#60728a' },
] as const

export type AccentId = (typeof ACCENTS)[number]['id']
