// A safe's combination dial, as in src-tauri/icons/icon.svg.
const ticks = Array.from({ length: 40 }, (_, i) => {
  const angle = ((i * 9 - 90) * Math.PI) / 180
  const at = (r: number) => [512 + r * Math.cos(angle), 534 + r * Math.sin(angle)]
  const long = i % 5 === 0
  const [x1, y1] = at(long ? 232 : 254)
  const [x2, y2] = at(282)
  return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} strokeWidth={long ? 18 : 12} />
})

export const Logo = ({ className = 'size-7' }: { className?: string }) => (
  <svg viewBox="64 64 896 896" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="sv-logo" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#64748b" />
        <stop offset="0.5" stopColor="#334155" />
        <stop offset="1" stopColor="#0f172a" />
      </linearGradient>
    </defs>
    <rect x="64" y="64" width="896" height="896" rx="200" fill="url(#sv-logo)" />
    <circle cx="512" cy="534" r="314" fill="#fff" />
    <g stroke="#1e293b" strokeLinecap="round">
      {ticks}
    </g>
    <circle cx="512" cy="534" r="178" fill="#1e293b" />
    <circle cx="512" cy="534" r="122" fill="none" stroke="#fff" strokeOpacity="0.35" strokeWidth="14" />
    <rect x="478" y="420" width="68" height="228" rx="34" fill="#fff" />
    <path d="M462 130h100l-50 82z" fill="#fff" stroke="#fff" strokeWidth="18" strokeLinejoin="round" />
  </svg>
)
