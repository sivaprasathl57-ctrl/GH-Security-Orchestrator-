import React, { useState, useEffect, useCallback } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

interface CinematicIntroProps {
  onEnter: () => void;
  isOpen?: boolean;
}

const CIPHER_SYMBOLS = ['0', '1', 'X', 'Z', '9', '4', '#', '!', '?', '<', '>', '/', '$', '%', '&', '*', '@', '§', 'Δ', 'Ø', 'Ξ', 'Ψ'];

const TARGET_NAME = 'SIVA PRASATH L';

interface GlitchNameDisplayProps {
  text: string;
  revealedCount: number;
  isScrambling: boolean;
}

// Cinema-Grade RGB Cyber Glitch Decryption Component
function GlitchNameDisplay({ text, revealedCount, isScrambling }: GlitchNameDisplayProps) {
  return (
    <div className="glitch-wrapper py-4 px-2 sm:px-6">
      {/* Layer 1: Electric Cyan Aberration Channel */}
      <div
        aria-hidden="true"
        className="glitch-channel-cyan font-mono font-bold text-3xl sm:text-5xl md:text-6xl lg:text-7xl tracking-[0.14em] sm:tracking-[0.2em] uppercase whitespace-nowrap flex items-center justify-center"
      >
        {text}
      </div>

      {/* Layer 2: Neon Red/Magenta Aberration Channel */}
      <div
        aria-hidden="true"
        className="glitch-channel-red font-mono font-bold text-3xl sm:text-5xl md:text-6xl lg:text-7xl tracking-[0.14em] sm:tracking-[0.2em] uppercase whitespace-nowrap flex items-center justify-center"
      >
        {text}
      </div>

      {/* Layer 3: High-Velocity Upper Slice Horizontal Tear */}
      <div
        aria-hidden="true"
        className="glitch-slice-1 font-mono font-bold text-3xl sm:text-5xl md:text-6xl lg:text-7xl tracking-[0.14em] sm:tracking-[0.2em] uppercase whitespace-nowrap flex items-center justify-center"
      >
        {text}
      </div>

      {/* Layer 4: High-Velocity Lower Slice Horizontal Tear */}
      <div
        aria-hidden="true"
        className="glitch-slice-2 font-mono font-bold text-3xl sm:text-5xl md:text-6xl lg:text-7xl tracking-[0.14em] sm:tracking-[0.2em] uppercase whitespace-nowrap flex items-center justify-center"
      >
        {text}
      </div>

      {/* Master Center Text: Crisp Core White with Digital Jitter & Chromatic Text Shadow */}
      <div className="glitch-text-core font-mono font-bold text-3xl sm:text-5xl md:text-6xl lg:text-7xl tracking-[0.14em] sm:tracking-[0.2em] uppercase whitespace-nowrap flex items-center justify-center">
        {text.split('').map((char, index) => {
          const isResolved = index < revealedCount || !isScrambling;
          return (
            <span
              key={index}
              className={`inline-block transition-colors duration-100 ${
                char === ' '
                  ? 'w-[0.45em]'
                  : isResolved
                  ? 'text-white'
                  : 'text-[#00f0ff]'
              }`}
            >
              {char === ' ' ? '\u00A0' : char}
            </span>
          );
        })}
      </div>
    </div>
  );
}

export default function CinematicIntro({ onEnter, isOpen = true }: CinematicIntroProps) {
  // Timeline phases:
  // 1. 'scramble': 0s - 3.5s (Accurate Cyber RGB Glitch Decryption)
  // 2. 'blackout': 3.5s - 8.5s (5 SECONDS OF ONLY PURE BLACK SCREEN)
  // 3. 'unlock': 8.5s - 9.2s (Curtain slides open)
  // 4. 'done': 9.2s+ (Portfolio main website displayed)
  const [phase, setPhase] = useState<'scramble' | 'blackout' | 'unlock' | 'done'>('scramble');

  const [displayText, setDisplayText] = useState('SIVA PRASATH L');
  const [revealedCount, setRevealedCount] = useState(0);

  // Scramble loop for decryption during 'scramble' phase
  useEffect(() => {
    if (phase !== 'scramble') return;

    let tick = 0;
    const interval = setInterval(() => {
      tick++;

      // Progressively decrypt from left to right over ~2.0 seconds, then remain locked with full glitch intensity
      const progress = Math.min(1, tick / 42);
      const charsToReveal = Math.floor(progress * TARGET_NAME.length);
      setRevealedCount(charsToReveal);

      const generated = TARGET_NAME.split('').map((char, index) => {
        if (char === ' ') return ' ';
        if (index < charsToReveal) {
          return char;
        }
        return CIPHER_SYMBOLS[Math.floor(Math.random() * CIPHER_SYMBOLS.length)];
      }).join('');

      setDisplayText(generated);
    }, 45);

    return () => clearInterval(interval);
  }, [phase]);

  // Master Timeline Controller
  useEffect(() => {
    // At 3.5 seconds: Transition to 5 SECONDS OF PURE BLACK SCREEN
    const blackoutTimer = setTimeout(() => {
      setPhase('blackout');
    }, 3500);

    // At 8.5 seconds (3.5s + 5.0s black screen): Trigger unlock shutter reveal
    const unlockTimer = setTimeout(() => {
      setPhase('unlock');
    }, 8500);

    // At 9.2 seconds: Complete intro and reveal portfolio website
    const doneTimer = setTimeout(() => {
      setPhase('done');
      onEnter();
    }, 9200);

    return () => {
      clearTimeout(blackoutTimer);
      clearTimeout(unlockTimer);
      clearTimeout(doneTimer);
    };
  }, [onEnter]);

  // Skip immediately on click or hotkey
  const skipImmediately = useCallback(() => {
    setPhase('unlock');
    setTimeout(() => {
      setPhase('done');
      onEnter();
    }, 300);
  }, [onEnter]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.code === 'Space' || e.code === 'Enter' || e.code === 'Escape') {
        skipImmediately();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [skipImmediately]);

  if (!isOpen || phase === 'done') return null;

  return (
    <div
      onClick={skipImmediately}
      className="fixed inset-0 z-[100] bg-[#000000] text-white flex items-center justify-center select-none cursor-pointer overflow-hidden"
    >
      {/* Background Subtle Cyber Depth Glow */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,rgba(0,240,255,0.06)_0%,rgba(0,0,0,0.95)_70%,#000000_100%)] pointer-events-none z-10" />

      {/* Subtle Cyber Grid Lines Overlay */}
      <div
        className="absolute inset-0 pointer-events-none opacity-10 z-10"
        style={{
          backgroundImage: 'radial-gradient(rgba(0, 240, 255, 0.25) 1px, transparent 1px)',
          backgroundSize: '32px 32px',
        }}
      />

      {/* CRT Scanlines Overlay for Authentic Glitch Texture */}
      <div className="absolute inset-0 pointer-events-none z-20 glitch-scanlines opacity-40" />

      {/* Horizontal Glitch Tear Bar */}
      <div className="absolute left-0 right-0 h-1 bg-gradient-to-r from-transparent via-cyan-400/60 to-transparent pointer-events-none z-25 animate-glitch-tear-bar" />

      {/* Top & Bottom Slide Shutters for Final Reveal */}
      <motion.div
        initial={{ y: '0%' }}
        animate={{ y: phase === 'unlock' ? '-100%' : '0%' }}
        transition={{ duration: 0.7, ease: [0.77, 0, 0.175, 1] }}
        className="absolute top-0 left-0 right-0 h-1/2 bg-[#000000] z-30 pointer-events-none border-b border-cyan-500/20"
      />
      <motion.div
        initial={{ y: '0%' }}
        animate={{ y: phase === 'unlock' ? '100%' : '0%' }}
        transition={{ duration: 0.7, ease: [0.77, 0, 0.175, 1] }}
        className="absolute bottom-0 left-0 right-0 h-1/2 bg-[#000000] z-30 pointer-events-none border-t border-cyan-500/20"
      />

      {/* PHASE 1: ACCURATE RGB GLITCH DECRYPTION NAME DISPLAY */}
      <AnimatePresence>
        {phase === 'scramble' && (
          <motion.div
            initial={{ opacity: 0, scale: 0.94 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 1.06 }}
            transition={{ duration: 0.5 }}
            className="relative z-40 px-4 text-center max-w-7xl mx-auto w-full flex flex-col items-center justify-center space-y-6"
          >
            {/* Primary Glitch Decryption Line */}
            <div className="w-full flex justify-center items-center overflow-x-hidden py-2">
              <GlitchNameDisplay
                text={displayText}
                revealedCount={revealedCount}
                isScrambling={phase === 'scramble'}
              />
            </div>

            {/* High-Tech Cyber Decryption Status Badge */}
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.2 }}
              className="flex items-center gap-2.5 px-5 py-2 rounded-full bg-cyan-950/40 border border-cyan-500/40 text-cyan-300 font-mono text-xs sm:text-sm tracking-widest uppercase shadow-[0_0_20px_rgba(0,240,255,0.2)] backdrop-blur-md"
            >
              <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 animate-ping" />
              <span>Identity Decryption Protocol // Active</span>
            </motion.div>

            {/* Subtle Skip Instruction */}
            <motion.p
              initial={{ opacity: 0 }}
              animate={{ opacity: 0.6 }}
              transition={{ delay: 0.6 }}
              className="font-mono text-[11px] tracking-[0.25em] text-cyan-100/50 hover:text-cyan-300 transition-colors pt-4 uppercase"
            >
              [ Click anywhere or press space to enter ]
            </motion.p>
          </motion.div>
        )}
      </AnimatePresence>

      {/* PHASE 2: 5 SECONDS OF PURE BLACK SCREEN - No text, no icons, 100% black */}
      {phase === 'blackout' && (
        <div className="absolute inset-0 bg-[#000000] z-40 pointer-events-none" />
      )}
    </div>
  );
}
