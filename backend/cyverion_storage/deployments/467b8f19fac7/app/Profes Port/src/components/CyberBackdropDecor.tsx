import React, { useEffect, useState } from 'react';

/**
 * Layered futuristic cybersecurity overlays preserving the visual identity:
 * - Animated neon-magenta & gold edge circuit traces with travelling light pulses
 * - Diagonal light ribbons & ambient deep-purple glows
 * - Subtle cursor-following radial illumination
 * - Visually subtle hooded cybersecurity figure with glowing </> laptop on the right
 */
export default function CyberBackdropDecor() {
  const [cursor, setCursor] = useState({ x: 50, y: 35, active: false });

  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReducedMotion) return;

    const handleMove = (e: PointerEvent) => {
      const x = (e.clientX / Math.max(window.innerWidth, 1)) * 100;
      const y = (e.clientY / Math.max(window.innerHeight, 1)) * 100;
      setCursor({ x, y, active: true });
    };

    window.addEventListener('pointermove', handleMove, { passive: true });
    return () => window.removeEventListener('pointermove', handleMove);
  }, []);

  return (
    <div
      aria-hidden="true"
      className="fixed inset-0 z-[1] pointer-events-none overflow-hidden select-none"
    >
      {/* Ambient Deep-Purple & Magenta Glow Ribbons */}
      <div className="absolute -top-28 -left-24 w-[520px] h-[520px] rounded-full bg-[#9747FF]/16 blur-[125px]" />
      <div className="absolute top-[18%] left-[22%] w-[480px] h-[260px] -rotate-12 rounded-full bg-[#15071F]/65 blur-[110px]" />
      <div className="absolute top-[12%] right-[8%] w-[520px] h-[520px] rounded-full bg-[#EF00FF]/10 blur-[135px]" />
      <div className="absolute bottom-[-10%] left-[35%] w-[640px] h-[300px] rounded-full bg-[#9747FF]/10 blur-[120px]" />

      {/* Subtle Mouse-Following Radial Illumination */}
      <div
        className="hidden md:block absolute inset-0 transition-opacity duration-500"
        style={{
          opacity: cursor.active ? 1 : 0,
          background: `radial-gradient(540px circle at ${cursor.x}% ${cursor.y}%, rgba(151, 71, 255, 0.08), rgba(239, 0, 255, 0.025) 36%, transparent 72%)`,
        }}
      />

      {/* Diagonal Gold & Purple Light Beams + Edge Circuit Traces */}
      <svg
        className="absolute inset-0 w-full h-full opacity-60"
        viewBox="0 0 1440 900"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
      >
        <defs>
          <linearGradient id="beam-gold" x1="0%" y1="100%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#FFD447" stopOpacity="0" />
            <stop offset="45%" stopColor="#FFD447" stopOpacity="0.42" />
            <stop offset="100%" stopColor="#EF00FF" stopOpacity="0" />
          </linearGradient>
          <filter id="soft-spark" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Soft diagonal streaks */}
        <line x1="560" y1="210" x2="770" y2="30" stroke="url(#beam-gold)" strokeWidth="1.2" />
        <circle cx="655" cy="128" r="2.2" fill="#FFD447" filter="url(#soft-spark)" opacity="0.82" />
        <line x1="1270" y1="265" x2="1435" y2="115" stroke="url(#beam-gold)" strokeWidth="1.4" />
        <circle cx="1340" cy="201" r="2.4" fill="#FFD447" filter="url(#soft-spark)" opacity="0.85" />

        {/* Left Edge Circuit Traces + Light Pulses */}
        <g opacity="0.72">
          <path
            d="M0 320 H54 L78 344 V420 L48 450 H0"
            stroke="#9747FF"
            strokeOpacity="0.28"
            strokeWidth="1.2"
          />
          <path
            d="M0 320 H54 L78 344 V420 L48 450 H0"
            stroke="#EF00FF"
            strokeWidth="1.5"
            strokeDasharray="36 220"
            className="animate-circuit-pulse"
          />
          <path
            d="M0 385 H36 L58 407 V495"
            stroke="#FFD447"
            strokeOpacity="0.22"
            strokeWidth="1"
          />
          <path
            d="M0 385 H36 L58 407 V495"
            stroke="#FFD447"
            strokeWidth="1.3"
            strokeDasharray="24 190"
            className="animate-circuit-pulse-slow"
          />
          <circle cx="78" cy="344" r="2.3" fill="#EF00FF" filter="url(#soft-spark)" />
          <circle cx="58" cy="495" r="2.1" fill="#FFD447" filter="url(#soft-spark)" />
        </g>

        {/* Right Edge Circuit Traces + Light Pulses */}
        <g opacity="0.76">
          <path
            d="M1440 85 H1375 L1342 118 V205 L1382 245 H1440"
            stroke="#9747FF"
            strokeOpacity="0.32"
            strokeWidth="1.2"
          />
          <path
            d="M1440 85 H1375 L1342 118 V205 L1382 245 H1440"
            stroke="#EF00FF"
            strokeWidth="1.5"
            strokeDasharray="40 210"
            className="animate-circuit-pulse"
          />
          <path
            d="M1440 160 H1395 L1365 190 V270"
            stroke="#FFD447"
            strokeOpacity="0.24"
            strokeWidth="1"
          />
          <path
            d="M1440 160 H1395 L1365 190 V270"
            stroke="#FFD447"
            strokeWidth="1.3"
            strokeDasharray="24 200"
            className="animate-circuit-pulse-slow"
          />
          <circle cx="1342" cy="118" r="2.3" fill="#EF00FF" filter="url(#soft-spark)" />
          <circle cx="1365" cy="270" r="2.1" fill="#FFD447" filter="url(#soft-spark)" />
        </g>
      </svg>

      {/* Right-Side Hooded Cybersecurity Figure with Laptop (Kept Visually Subtle) */}
      <div
        className="hidden lg:block absolute right-0 top-[210px] xl:top-[195px] w-[240px] xl:w-[295px] h-[285px] opacity-55 xl:opacity-65 pointer-events-none"
        style={{
          maskImage: 'radial-gradient(ellipse 85% 85% at 65% 50%, black 45%, transparent 100%)',
          WebkitMaskImage: 'radial-gradient(ellipse 85% 85% at 65% 50%, black 45%, transparent 100%)',
        }}
      >
        <div className="absolute right-4 top-6 w-48 h-48 rounded-full bg-[#9747FF]/22 blur-[60px]" />

        <svg
          viewBox="0 0 320 320"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          className="w-full h-full drop-shadow-[0_0_22px_rgba(151,71,255,0.35)]"
        >
          <defs>
            <linearGradient id="hacker-hood-fill" x1="120" y1="30" x2="260" y2="250" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#1A082E" />
              <stop offset="55%" stopColor="#0C0316" />
              <stop offset="100%" stopColor="#08030F" />
            </linearGradient>
            <linearGradient id="hacker-rim" x1="105" y1="45" x2="265" y2="220" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#EF00FF" stopOpacity="0.72" />
              <stop offset="50%" stopColor="#9747FF" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#4C1D95" stopOpacity="0.18" />
            </linearGradient>
            <linearGradient id="laptop-screen" x1="65" y1="150" x2="185" y2="235" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#260A3E" />
              <stop offset="50%" stopColor="#15071F" />
              <stop offset="100%" stopColor="#240A38" />
            </linearGradient>
            <linearGradient id="laptop-glow" x1="65" y1="150" x2="185" y2="235" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#EF00FF" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#9747FF" stopOpacity="0.85" />
            </linearGradient>
          </defs>

          <path
            d="M84 265 C92 212 128 178 164 170 C150 156 144 134 146 112 C148 82 172 58 205 56 C240 54 266 78 272 114 C276 138 270 158 260 172 C292 184 316 216 320 265 Z"
            fill="url(#hacker-hood-fill)"
            stroke="url(#hacker-rim)"
            strokeWidth="1.8"
          />

          <path
            d="M174 84 C156 98 153 136 169 159 C183 176 218 176 232 155 C244 136 242 98 224 83 C210 72 188 73 174 84 Z"
            fill="#040108"
            stroke="#9747FF"
            strokeOpacity="0.3"
            strokeWidth="1.2"
          />

          <path
            d="M150 132 C142 155 152 178 175 186"
            stroke="#9747FF"
            strokeOpacity="0.35"
            strokeWidth="1.2"
            strokeLinecap="round"
          />
          <path
            d="M254 118 C264 145 256 175 236 188"
            stroke="#EF00FF"
            strokeOpacity="0.3"
            strokeWidth="1.2"
            strokeLinecap="round"
          />

          <g className="animate-pulse" style={{ animationDuration: '5s' }}>
            <rect
              x="66"
              y="152"
              width="124"
              height="82"
              rx="8"
              transform="rotate(-4 128 193)"
              fill="#EF00FF"
              fillOpacity="0.12"
            />
            <rect
              x="68"
              y="154"
              width="120"
              height="78"
              rx="7"
              transform="rotate(-4 128 193)"
              fill="url(#laptop-screen)"
              stroke="url(#laptop-glow)"
              strokeWidth="1.8"
            />
            <g transform="rotate(-4 128 193)">
              <path
                d="M111 184 L98 193 L111 202"
                stroke="#F8F7FC"
                strokeOpacity="0.85"
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d="M132 181 L123 205"
                stroke="#FFD447"
                strokeOpacity="0.9"
                strokeWidth="2.8"
                strokeLinecap="round"
              />
              <path
                d="M145 184 L158 193 L145 202"
                stroke="#F8F7FC"
                strokeOpacity="0.85"
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </g>
          </g>

          <path
            d="M64 236 L194 228 L236 254 L94 264 Z"
            fill="#15071F"
            stroke="#9747FF"
            strokeOpacity="0.5"
            strokeWidth="1.4"
          />
          <ellipse cx="146" cy="248" rx="68" ry="12" fill="#EF00FF" fillOpacity="0.1" />
        </svg>
      </div>
    </div>
  );
}
