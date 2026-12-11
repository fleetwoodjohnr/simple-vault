export function bytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

export const date = (ms: number) => (ms ? new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—')
export const dateTime = (ms: number) => (ms ? new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—')

export function kdfText(kdf: { name: string } & Record<string, unknown>): string {
  if (kdf.name === 'argon2id') return `Argon2id, ${Math.round((kdf.m_kib as number) / 1024)} MiB, ${kdf.t} passes, ${kdf.p} lanes`
  if (kdf.name === 'scrypt') return `scrypt, N=2^${kdf.log_n}, r=${kdf.r}, p=${kdf.p}`
  return `PBKDF2-SHA256, ${(kdf.iterations as number).toLocaleString()} iterations`
}

/** Seconds left, from how far a job has come. */
export function eta(done: number, total: number, startedMs: number, nowMs: number): string {
  if (!total || done <= 0 || done >= total) return ''
  const seconds = Math.round(((total - done) / done) * ((nowMs - startedMs) / 1000))
  if (seconds < 1) return ''
  return seconds < 90 ? `about ${seconds} s left` : `about ${Math.round(seconds / 60)} min left`
}

export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
