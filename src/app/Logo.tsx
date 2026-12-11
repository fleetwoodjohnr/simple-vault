export const Logo = ({ className = 'size-7' }: { className?: string }) => (
  <svg viewBox="64 64 896 896" className={className} aria-hidden="true">
    <defs>
      <linearGradient id="sv-logo" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#d946ef" />
        <stop offset="0.5" stopColor="#a21caf" />
        <stop offset="1" stopColor="#581c87" />
      </linearGradient>
    </defs>
    <rect x="64" y="64" width="896" height="896" rx="200" fill="url(#sv-logo)" />
    <rect x="236" y="214" width="552" height="596" rx="56" fill="#fff" />
    <path d="M396 476V396a116 116 0 0 1 232 0v80" fill="none" stroke="#a21caf" strokeWidth="54" strokeLinecap="round" />
    <rect x="336" y="468" width="352" height="262" rx="46" fill="#a21caf" />
    <circle cx="512" cy="570" r="42" fill="#fff" />
    <rect x="492" y="582" width="40" height="80" rx="20" fill="#fff" />
  </svg>
)
