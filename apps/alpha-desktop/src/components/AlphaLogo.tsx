export function AlphaLogo({ size = 40 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 1024 1024"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="Alpha"
    >
      <defs>
        <linearGradient id="alpha-bg" x1="512" y1="64" x2="512" y2="960" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1b1e34" />
          <stop offset="100%" stopColor="#0b0c14" />
        </linearGradient>
        <radialGradient id="alpha-glow" cx="50%" cy="32%" r="55%">
          <stop offset="0%" stopColor="#6366f1" stopOpacity="0.34" />
          <stop offset="100%" stopColor="#6366f1" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="alpha-stroke" x1="512" y1="220" x2="512" y2="800" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#eef2ff" />
          <stop offset="50%" stopColor="#a5b4fc" />
          <stop offset="100%" stopColor="#6366f1" />
        </linearGradient>
        <linearGradient id="alpha-rim" x1="512" y1="64" x2="512" y2="960" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.24" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0.04" />
        </linearGradient>
      </defs>

      {/* Rounded squircle container */}
      <rect x="64" y="64" width="896" height="896" rx="212" fill="url(#alpha-bg)" />
      <rect x="64" y="64" width="896" height="896" rx="212" fill="url(#alpha-glow)" />
      <rect
        x="67"
        y="67"
        width="890"
        height="890"
        rx="209"
        stroke="url(#alpha-rim)"
        strokeWidth="6"
      />

      {/* Precision Geometric Alpha 'A' */}
      <path
        d="M512 224L256 792H352L420 634H604L672 792H768L512 224ZM456 548L512 410L568 548H456Z"
        fill="url(#alpha-stroke)"
      />

      {/* Cryptographic Branch Node Crossbar Accent */}
      <circle cx="512" cy="592" r="34" fill="#0b0c14" stroke="#c7d2fe" strokeWidth="14" />
      <circle cx="512" cy="592" r="12" fill="#eef2ff" />
    </svg>
  );
}
