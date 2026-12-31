export function AlphaVersionLoopIcon({
  size = 20,
  monochrome = false,
}: {
  size?: number;
  monochrome?: boolean;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 1024 1024"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      {!monochrome && (
        <defs>
          <linearGradient id="alpha-loop-grad" x1="220" y1="270" x2="790" y2="750" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#38bdf8" />
            <stop offset="45%" stopColor="#4f46e5" />
            <stop offset="100%" stopColor="#9333ea" />
          </linearGradient>
        </defs>
      )}
      <path
        d="M736 300C684 360 634 432 590 506C548 578 498 666 420 688C334 712 248 648 242 544C236 436 312 340 416 334C506 329 564 404 606 496C648 588 686 664 736 724"
        stroke={monochrome ? "currentColor" : "url(#alpha-loop-grad)"}
        strokeWidth="86"
        strokeLinecap="butt"
        strokeLinejoin="round"
      />
      <path
        d="M736 300C684 360 634 432 590 506C548 578 498 666 420 688C334 712 248 648 242 544C236 436 312 340 416 334C506 329 564 404 606 496C648 588 686 664 736 724"
        stroke="var(--bg-chrome-solid)"
        strokeOpacity={monochrome ? "0.85" : "0.75"}
        strokeWidth="12"
        strokeLinecap="butt"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function AlphaLogo({
  size = 40,
  variant = "dark",
}: {
  size?: number;
  variant?: "dark" | "light";
}) {
  const isLight = variant === "light";
  const gradId = isLight ? "alpha-rib-light" : "alpha-rib-dark";
  const bgId = isLight ? "alpha-bg-light" : "alpha-bg-dark";
  const rimId = isLight ? "alpha-rim-light" : "alpha-rim-dark";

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
        <linearGradient id={bgId} x1="512" y1="64" x2="512" y2="960" gradientUnits="userSpaceOnUse">
          {isLight ? (
            <>
              <stop offset="0%" stopColor="#ffffff" />
              <stop offset="100%" stopColor="#e5e9f2" />
            </>
          ) : (
            <>
              <stop offset="0%" stopColor="#23262f" />
              <stop offset="100%" stopColor="#12141a" />
            </>
          )}
        </linearGradient>
        <linearGradient id={rimId} x1="512" y1="64" x2="512" y2="960" gradientUnits="userSpaceOnUse">
          {isLight ? (
            <>
              <stop offset="0%" stopColor="#ffffff" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#cbd5e1" stopOpacity="0.7" />
            </>
          ) : (
            <>
              <stop offset="0%" stopColor="#ffffff" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#ffffff" stopOpacity="0.05" />
            </>
          )}
        </linearGradient>
        <linearGradient id={gradId} x1="220" y1="270" x2="790" y2="750" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="45%" stopColor="#4f46e5" />
          <stop offset="100%" stopColor="#9333ea" />
        </linearGradient>
      </defs>

      {/* macOS Squircle Base */}
      <rect x="64" y="64" width="896" height="896" rx="212" fill={`url(#${bgId})`} />
      <rect
        x="67"
        y="67"
        width="890"
        height="890"
        rx="209"
        stroke={`url(#${rimId})`}
        strokeWidth="6"
      />

      {/* Double-stroke Alpha (α) Ribbon Mark */}
      <path
        d="M736 300C684 360 634 432 590 506C548 578 498 666 420 688C334 712 248 648 242 544C236 436 312 340 416 334C506 329 564 404 606 496C648 588 686 664 736 724"
        stroke={`url(#${gradId})`}
        strokeWidth="86"
        strokeLinecap="butt"
        strokeLinejoin="round"
      />
      <path
        d="M736 300C684 360 634 432 590 506C548 578 498 666 420 688C334 712 248 648 242 544C236 436 312 340 416 334C506 329 564 404 606 496C648 588 686 664 736 724"
        stroke={isLight ? "#eef2ff" : "#181a22"}
        strokeOpacity={isLight ? "0.55" : "0.75"}
        strokeWidth="12"
        strokeLinecap="butt"
        strokeLinejoin="round"
      />
    </svg>
  );
}
