import React, { useState, useRef } from 'react';
import { motion } from 'framer-motion';
import { MOTION_EASE } from '../styles/theme';

interface AnchoredTool {
  id: string;
  label: string;
  title: string;
  tooltipClass: string;
  floatClass: string;
  angleDeg: number;
  ring: 'inner' | 'outer';
  badge: React.ReactNode;
}

// 11 cybersecurity & database tool badges anchored around the shield (upright & spaced)
const ANCHORED_TOOLS: AnchoredTool[] = [
  {
    id: 'neo4j',
    label: 'Neo4j',
    title: 'Neo4j — Graph Database & Threat Intel',
    tooltipClass: 'border-cyan-400/50 text-cyan-200',
    floatClass: 'animate-float-2',
    angleDeg: -90,
    ring: 'outer',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#091b26]/95 border border-cyan-400/55 shadow-[0_0_14px_rgba(34,211,238,0.24)] flex items-center gap-1.5 group-hover:border-cyan-300 group-hover:shadow-[0_0_22px_rgba(34,211,238,0.5)] transition-all duration-300">
        <svg className="w-3.5 h-3.5 text-cyan-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
          <circle cx="6" cy="12" r="2.8" fill="#008cc1" />
          <circle cx="18" cy="6" r="2.8" fill="#00e5ff" />
          <circle cx="18" cy="18" r="2.8" fill="#22c55e" />
          <line x1="8.8" y1="12" x2="15.2" y2="7" stroke="#38bdf8" />
          <line x1="8.8" y1="12" x2="15.2" y2="17" stroke="#38bdf8" />
        </svg>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono tracking-wider text-cyan-200">Neo4j</span>
      </div>
    ),
  },
  {
    id: 'postgresql',
    label: 'PostgreSQL',
    title: 'PostgreSQL — Enterprise Relational Database',
    tooltipClass: 'border-sky-400/50 text-sky-200',
    floatClass: 'animate-float-4',
    angleDeg: -56,
    ring: 'inner',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#0d192b]/95 border border-sky-400/55 shadow-[0_0_14px_rgba(56,189,248,0.22)] flex items-center gap-1.5 group-hover:border-sky-300 group-hover:shadow-[0_0_22px_rgba(56,189,248,0.5)] transition-all duration-300">
        <span className="w-4 h-4 rounded-full bg-sky-500/25 border border-sky-300/60 flex items-center justify-center text-[8px] font-bold text-sky-200">
          PG
        </span>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono text-sky-100">PostgreSQL</span>
      </div>
    ),
  },
  {
    id: 'mysql',
    label: 'MySQL',
    title: 'MySQL — Relational Database Security',
    tooltipClass: 'border-teal-400/50 text-teal-200',
    floatClass: 'animate-float-5',
    angleDeg: -22,
    ring: 'outer',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#0a2126]/95 border border-teal-400/55 shadow-[0_0_14px_rgba(45,212,191,0.22)] flex items-center gap-1.5 group-hover:border-teal-300 group-hover:shadow-[0_0_22px_rgba(45,212,191,0.48)] transition-all duration-300">
        <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none">
          <path d="M19.5 9.5C18 7.5 15.5 6.5 13 7C10.5 7.5 8.5 9.5 7.5 12C6.5 14.5 7 17.5 9 19.5C11 21.5 14 22 16.5 21C15 20 14 18.5 14 17C14 15 15.5 13.5 17.5 13.5C18.5 13.5 19.5 14 20 15C20.5 13 20.5 11 19.5 9.5Z" fill="#00758f" />
          <path d="M8.5 6C9.5 5 11 4.5 12.5 4.5C11.5 5.5 11 7 11.5 8.5C10 7.5 9 6.5 8.5 6Z" fill="#f29111" />
        </svg>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono text-teal-200">MySQL</span>
      </div>
    ),
  },
  {
    id: 'sqli',
    label: 'SQL Injection',
    title: 'SQL Injection — Web Application Exploitation',
    tooltipClass: 'border-[#FFD447]/60 text-[#FFD447]',
    floatClass: 'animate-float-3',
    angleDeg: 12,
    ring: 'inner',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#241608]/95 border border-[#FFD447]/60 shadow-[0_0_14px_rgba(255,212,71,0.2)] flex items-center gap-1 group-hover:border-[#FFD447] group-hover:shadow-[0_0_22px_rgba(255,212,71,0.48)] transition-all duration-300">
        <span className="text-[#FFD447] font-mono text-[10px] sm:text-[11px] font-black">1=1</span>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono text-amber-200">SQLi</span>
      </div>
    ),
  },
  {
    id: 'john',
    label: 'John the Ripper',
    title: 'John the Ripper — Password Hash Auditing',
    tooltipClass: 'border-rose-400/55 text-rose-200',
    floatClass: 'animate-float-6',
    angleDeg: 45,
    ring: 'outer',
    badge: (
      <div className="w-11 h-11 rounded-2xl bg-[#240a14]/95 border border-rose-500/55 shadow-[0_0_14px_rgba(244,63,94,0.26)] flex flex-col items-center justify-center p-1 group-hover:border-rose-400 group-hover:shadow-[0_0_22px_rgba(244,63,94,0.5)] transition-all duration-300">
        <span className="text-[10px] font-black text-rose-400 tracking-tighter leading-none">JOHN</span>
        <span className="text-[7px] font-bold text-[#F8F7FC] tracking-widest leading-none mt-0.5">RIPPER</span>
      </div>
    ),
  },
  {
    id: 'nmap',
    label: 'Nmap',
    title: 'Nmap — Network Mapper & Port Auditing',
    tooltipClass: 'border-emerald-400/55 text-emerald-200',
    floatClass: 'animate-float-5',
    angleDeg: 78,
    ring: 'inner',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#092116]/95 border border-emerald-400/55 shadow-[0_0_14px_rgba(52,211,153,0.24)] flex items-center gap-1.5 group-hover:border-emerald-300 group-hover:shadow-[0_0_22px_rgba(52,211,153,0.5)] transition-all duration-300">
        <span className="relative flex h-2 w-2">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
          <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
        </span>
        <span className="text-[10px] sm:text-[11px] font-black font-mono tracking-wider text-emerald-300">Nmap</span>
      </div>
    ),
  },
  {
    id: 'metasploit',
    label: 'Metasploit',
    title: 'Metasploit Framework — Exploit Validation',
    tooltipClass: 'border-indigo-400/55 text-indigo-200',
    floatClass: 'animate-float-2',
    angleDeg: 112,
    ring: 'outer',
    badge: (
      <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-2xl bg-[#101836]/95 border border-indigo-400/55 shadow-[0_0_14px_rgba(99,102,241,0.26)] flex items-center justify-center group-hover:border-indigo-300 group-hover:shadow-[0_0_22px_rgba(99,102,241,0.5)] transition-all duration-300">
        <span className="text-indigo-300 font-extrabold text-sm sm:text-base font-mono">
          M<span className="text-cyan-300 text-xs">f</span>
        </span>
      </div>
    ),
  },
  {
    id: 'kali',
    label: 'Kali Linux',
    title: 'Kali Linux — Penetration Testing OS',
    tooltipClass: 'border-cyan-400/55 text-cyan-200',
    floatClass: 'animate-float-3',
    angleDeg: 145,
    ring: 'inner',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#091829]/95 border border-cyan-400/55 shadow-[0_0_14px_rgba(34,211,238,0.24)] flex items-center gap-1.5 group-hover:border-cyan-300 group-hover:shadow-[0_0_22px_rgba(34,211,238,0.5)] transition-all duration-300">
        <svg className="w-3.5 h-3.5 text-cyan-300" viewBox="0 0 24 24" fill="currentColor">
          <path d="M12 2C6.477 2 2 6.477 2 12c0 4.418 2.865 8.166 6.839 9.489.5.092.682-.217.682-.482 0-.237-.008-.866-.013-1.7-2.782.603-3.369-1.34-3.369-1.34-.454-1.156-1.11-1.464-1.11-1.464-.908-.62.069-.608.069-.608 1.003.07 1.53 1.03 1.53 1.03.892 1.529 2.341 1.087 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.11-4.555-4.943 0-1.091.39-1.984 1.029-2.683-.103-.253-.446-1.27.098-2.647 0 0 .84-.269 2.75 1.025A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.294 2.747-1.025 2.747-1.025.546 1.377.202 2.394.1 2.647.64.699 1.028 1.592 1.028 2.683 0 3.842-2.339 4.687-4.566 4.935.359.309.678.919.678 1.852 0 1.336-.012 2.415-.012 2.743 0 .267.18.578.688.48C19.138 20.163 22 16.418 22 12c0-5.523-4.477-10-10-10z" />
        </svg>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono tracking-wider text-cyan-200">Kali Linux</span>
      </div>
    ),
  },
  {
    id: 'burp',
    label: 'Burp Suite',
    title: 'Burp Suite — Web Vulnerability Scanner & Proxy',
    tooltipClass: 'border-orange-400/55 text-orange-200',
    floatClass: 'animate-float-1',
    angleDeg: 178,
    ring: 'outer',
    badge: (
      <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-2xl bg-[#1f1312]/95 border border-orange-500/55 shadow-[0_0_14px_rgba(249,115,22,0.26)] flex items-center justify-center group-hover:border-orange-400 group-hover:shadow-[0_0_22px_rgba(249,115,22,0.5)] transition-all duration-300">
        <span className="w-7 h-7 rounded-xl bg-[#e55934] flex items-center justify-center text-white font-serif font-black text-lg shadow-inner">
          b
        </span>
      </div>
    ),
  },
  {
    id: 'python',
    label: 'Python',
    title: 'Python — Security Automation & Exploit Tooling',
    tooltipClass: 'border-[#FFD447]/60 text-[#FFD447]',
    floatClass: 'animate-float-4',
    angleDeg: 211,
    ring: 'inner',
    badge: (
      <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-2xl bg-[#14172b]/95 border border-blue-400/55 shadow-[0_0_14px_rgba(59,130,246,0.24)] flex items-center justify-center p-2 group-hover:border-[#FFD447] group-hover:shadow-[0_0_22px_rgba(255,212,71,0.45)] transition-all duration-300">
        <svg className="w-6 h-6" viewBox="0 0 128 128">
          <path fill="#387eb8" d="M63.7 1.5c-30.8 0-28.9 13.4-28.9 13.4l.1 13.9h29.5v4.2H23.9S2 30.5 2 63.8c0 33.5 19.1 32.3 19.1 32.3h11.4V80.5s-.6-19.1 18.8-19.1h28.9s18.2.3 18.2-17.6V19.1s2.5-17.6-34.7-17.6zm-16 10.3c3.5 0 6.3 2.8 6.3 6.3s-2.8 6.3-6.3 6.3-6.3-2.8-6.3-6.3 2.8-6.3 6.3-6.3z" />
          <path fill="#ffe052" d="M64.3 126.5c30.8 0 28.9-13.4 28.9-13.4l-.1-13.9H63.6V95h40.5s21.9 2.5 21.9-30.8c0-33.5-19.1-32.3-19.1-32.3h-11.4v15.6s.6 19.1-18.8 19.1H47.8s-18.2-.3-18.2 17.6v24.7s-2.5 17.6 34.7 17.6zm16-10.3c-3.5 0-6.3-2.8-6.3-6.3s2.8-6.3 6.3-6.3 6.3 2.8 6.3 6.3-2.8 6.3-6.3 6.3z" />
        </svg>
      </div>
    ),
  },
  {
    id: 'hydra',
    label: 'Hydra',
    title: 'THC Hydra — Network Authentication Auditing',
    tooltipClass: 'border-[#EF00FF]/55 text-[#F5D0FE]',
    floatClass: 'animate-float-2',
    angleDeg: 243,
    ring: 'outer',
    badge: (
      <div className="px-2.5 py-1 sm:px-3 sm:py-1.5 rounded-full bg-[#1e0a2e]/95 border border-[#EF00FF]/55 shadow-[0_0_14px_rgba(239,0,255,0.24)] flex items-center gap-1.5 group-hover:border-[#EF00FF] group-hover:shadow-[0_0_22px_rgba(239,0,255,0.5)] transition-all duration-300">
        <svg className="w-3.5 h-3.5 text-[#EF00FF]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 2a4 4 0 0 0-4 4c0 2 1.5 3 2.5 4.5S11 13 11 15v5" />
          <path d="M16 4a3 3 0 0 0-3 3c0 1.5 1 2.5 1.5 3.5S15 13 15 15" />
          <path d="M8 5a3 3 0 0 1 3 3c0 1.5-1 2.5-1.5 3.5S9 14 9 16" />
        </svg>
        <span className="text-[10px] sm:text-[11px] font-bold font-mono tracking-wider text-purple-200">Hydra</span>
      </div>
    ),
  },
];

interface HeroPortraitShieldProps {
  name: string;
}

/**
 * Illuminated Portrait Shield + Two Concentric Orbital Light Rings + Anchored Upright Tool Badges
 */
export default function HeroPortraitShield({ name }: HeroPortraitShieldProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const [tilt, setTilt] = useState({ x: 0, y: 0 });

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const el = stageRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const nx = (e.clientX - rect.left - rect.width / 2) / (rect.width / 2);
    const ny = (e.clientY - rect.top - rect.height / 2) / (rect.height / 2);
    setTilt({
      x: -ny * 4.5,
      y: nx * 4.5,
    });
  };

  const handleMouseLeave = () => {
    setTilt({ x: 0, y: 0 });
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.94 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.85, delay: 0.18, ease: MOTION_EASE }}
      className="lg:col-span-6 flex items-center justify-center select-none py-4"
    >
      <div
        ref={stageRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        className="relative w-full max-w-[440px] sm:max-w-[530px] h-[420px] sm:h-[510px] flex items-center justify-center transition-transform duration-300 ease-out"
        style={{
          transform: `perspective(1000px) rotateX(${tilt.x.toFixed(2)}deg) rotateY(${tilt.y.toFixed(2)}deg)`,
        }}
      >
        {/* Layered Soft Purple & Neon Magenta Ambient Glow */}
        <div className="absolute w-[310px] sm:w-[390px] h-[310px] sm:h-[390px] rounded-full bg-[radial-gradient(circle,rgba(239,0,255,0.24)_0%,rgba(151,71,255,0.16)_46%,transparent_72%)] blur-2xl pointer-events-none" />
        <div className="absolute w-[230px] sm:w-[290px] h-[230px] sm:h-[290px] rounded-full bg-[radial-gradient(circle,rgba(151,71,255,0.26)_0%,transparent_70%)] blur-xl pointer-events-none" />

        {/* Outer Thin Orbital Ring + Travelling Data Particles */}
        <div className="absolute w-[316px] h-[316px] sm:w-[444px] sm:h-[444px] rounded-full border border-[#9747FF]/30 animate-orbit-ring-cw pointer-events-none">
          <span className="absolute -top-1 left-1/2 -translate-x-1/2 w-2 h-2 rounded-full bg-[#EF00FF] shadow-[0_0_12px_#EF00FF]" />
          <span className="absolute -bottom-1 left-1/2 -translate-x-1/2 w-2 h-2 rounded-full bg-[#FFD447] shadow-[0_0_12px_#FFD447]" />
          <span className="absolute top-1/2 -right-1 -translate-y-1/2 w-1.5 h-1.5 rounded-full bg-[#9747FF] shadow-[0_0_10px_#9747FF]" />
        </div>

        {/* Inner Thin Concentric Orbital Ring + Travelling Data Particles */}
        <div className="absolute w-[264px] h-[264px] sm:w-[372px] sm:h-[372px] rounded-full border border-dashed border-[#EF00FF]/25 animate-orbit-ring-ccw pointer-events-none">
          <span className="absolute top-1/2 -left-1 -translate-y-1/2 w-1.5 h-1.5 rounded-full bg-[#FFD447] shadow-[0_0_10px_#FFD447]" />
          <span className="absolute -top-0.5 right-1/4 w-1.5 h-1.5 rounded-full bg-[#EF00FF] shadow-[0_0_10px_#EF00FF]" />
        </div>

        {/* Levitating Portrait Shield (Portrait stays upright & distortion-free) */}
        <div className="animate-shield-float relative w-[228px] sm:w-[280px] h-[264px] sm:h-[324px] flex items-center justify-center z-10 pointer-events-none">
          {/* Animated Network Nodes Behind Portrait */}
          <svg
            className="absolute -inset-6 w-[calc(100%+3rem)] h-[calc(100%+3rem)] opacity-65"
            viewBox="0 0 320 360"
            fill="none"
          >
            <g stroke="#9747FF" strokeOpacity="0.38" strokeWidth="1">
              <line x1="36" y1="104" x2="108" y2="62" />
              <line x1="284" y1="104" x2="212" y2="62" />
              <line x1="32" y1="205" x2="88" y2="274" />
              <line x1="288" y1="205" x2="232" y2="274" />
              <line x1="36" y1="104" x2="32" y2="205" strokeDasharray="3 4" />
              <line x1="284" y1="104" x2="288" y2="205" strokeDasharray="3 4" />
            </g>
            <circle cx="36" cy="104" r="3.2" fill="#EF00FF" className="animate-node-pulse" />
            <circle cx="284" cy="104" r="3.2" fill="#FFD447" className="animate-node-pulse" style={{ animationDelay: '0.8s' }} />
            <circle cx="32" cy="205" r="2.8" fill="#9747FF" className="animate-node-pulse" style={{ animationDelay: '1.5s' }} />
            <circle cx="288" cy="205" r="2.8" fill="#EF00FF" className="animate-node-pulse" style={{ animationDelay: '2.2s' }} />
          </svg>

          {/* Faint Expanding Shield Pulse Every Few Seconds */}
          <svg
            className="absolute inset-0 w-full h-full z-0 pointer-events-none animate-shield-pulse-ring"
            viewBox="0 0 300 340"
            fill="none"
          >
            <path
              d="M150 18 L272 56 V164 C272 246 218 298 150 324 C82 298 28 246 28 164 V56 Z"
              stroke="#EF00FF"
              strokeWidth="2"
              strokeOpacity="0.65"
            />
          </svg>

          {/* Original Illuminated Portrait Inside Shield */}
          <img
            src="/hero_shield_perfect.png"
            alt={name}
            className="relative z-10 w-full h-full object-contain filter drop-shadow-[0_14px_40px_rgba(239,0,255,0.42)]"
          />

          {/* Subtle Light Refraction Sheen Clipped to Shield Contour */}
          <svg
            className="absolute inset-0 w-full h-full z-15 pointer-events-none"
            viewBox="0 0 300 340"
            fill="none"
          >
            <defs>
              <clipPath id="hero-shield-refract-clip">
                <path d="M150 18 L272 56 V164 C272 246 218 298 150 324 C82 298 28 246 28 164 V56 Z" />
              </clipPath>
              <linearGradient id="shield-refract-grad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#F8F7FC" stopOpacity="0" />
                <stop offset="45%" stopColor="#F8F7FC" stopOpacity="0.16" />
                <stop offset="55%" stopColor="#FFD447" stopOpacity="0.12" />
                <stop offset="100%" stopColor="#F8F7FC" stopOpacity="0" />
              </linearGradient>
            </defs>
            <g clipPath="url(#hero-shield-refract-clip)">
              <rect
                x="-60"
                y="0"
                width="130"
                height="340"
                fill="url(#shield-refract-grad)"
                className="animate-shield-refraction"
              />
            </g>
          </svg>

          {/* Animated Neon Shield Edge + Travelling Energy Beam */}
          <svg
            className="absolute inset-0 w-full h-full z-20 pointer-events-none"
            viewBox="0 0 300 340"
            fill="none"
          >
            <defs>
              <filter id="shield-neon-glow" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="3.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <linearGradient id="shield-stroke-grad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#EF00FF" />
                <stop offset="50%" stopColor="#F8F7FC" />
                <stop offset="100%" stopColor="#9747FF" />
              </linearGradient>
            </defs>
            <path
              d="M150 18 L272 56 V164 C272 246 218 298 150 324 C82 298 28 246 28 164 V56 Z"
              stroke="url(#shield-stroke-grad)"
              strokeWidth="2.2"
              strokeOpacity="0.72"
              filter="url(#shield-neon-glow)"
            />
            <path
              d="M150 18 L272 56 V164 C272 246 218 298 150 324 C82 298 28 246 28 164 V56 Z"
              stroke="#FFD447"
              strokeWidth="2.6"
              strokeLinecap="round"
              strokeDasharray="110 890"
              className="animate-shield-energy"
            />
          </svg>
        </div>

        {/* Anchored Upright Tool Badges Around Concentric Orbital Rings */}
        <div
          className="absolute inset-0 pointer-events-none z-20"
          style={
            {
              '--ring-inner': 'clamp(132px, 34vw, 186px)',
              '--ring-outer': 'clamp(158px, 41vw, 224px)',
            } as React.CSSProperties
          }
        >
          {ANCHORED_TOOLS.map((tool, index) => {
            const radiusVar = tool.ring === 'inner' ? 'var(--ring-inner)' : 'var(--ring-outer)';
            return (
              <div
                key={tool.id}
                className="absolute top-1/2 left-1/2 pointer-events-none"
                style={{
                  transform: `rotate(${tool.angleDeg}deg) translate(${radiusVar}) rotate(${-tool.angleDeg}deg)`,
                }}
              >
                <div className="-translate-x-1/2 -translate-y-1/2">
                  <motion.div
                    initial={{ opacity: 0, scale: 0.65 }}
                    animate={{ opacity: 1, scale: 1 }}
                    transition={{
                      duration: 0.45,
                      delay: 0.25 + index * 0.055,
                      ease: MOTION_EASE,
                    }}
                  >
                    <button
                      type="button"
                      aria-label={tool.title}
                      title={tool.title}
                      className={`${tool.floatClass} group pointer-events-auto relative focus:outline-none rounded-full`}
                    >
                      {tool.badge}
                      <span
                        role="tooltip"
                        className={`pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity duration-200 absolute -bottom-7 left-1/2 -translate-x-1/2 whitespace-nowrap text-[10px] font-mono bg-[#08030F]/95 border px-2 py-0.5 rounded shadow-lg z-30 ${tool.tooltipClass}`}
                      >
                        {tool.label}
                      </span>
                    </button>
                  </motion.div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </motion.div>
  );
}
