// The app icon's combination dial (src-tauri/icons/icon.svg), in the chosen highlight colour.
export const Logo = ({ className = 'size-7' }: { className?: string }) => (
  <svg viewBox="64 64 896 896" className={className} aria-hidden="true">
    <rect x="64" y="64" width="896" height="896" rx="200" fill="var(--accent)" />
    <rect x="262" y="246" width="500" height="500" rx="96" fill="#fff" />
    <circle cx="512" cy="496" r="150" fill="none" stroke="var(--accent)" strokeWidth="56" />
    <path d="M512 496L580 428" fill="none" stroke="var(--accent)" strokeWidth="56" strokeLinecap="round" />
  </svg>
)
