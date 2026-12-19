import React, { useState, useEffect, useRef } from 'react';
import { motion, useInView } from 'framer-motion';
import { Bug, ShieldCheck, Target, Trophy } from 'lucide-react';
import { personalData, type HeroStat } from '../data/portfolio';
import { MOTION_EASE } from '../styles/theme';

function CountUpStat({ stat, index }: { stat: HeroStat; index: number }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const inView = useInView(ref, { once: true, amount: 0.35 });
  const [displayCount, setDisplayCount] = useState(0);

  useEffect(() => {
    if (!inView) return;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (prefersReduced) {
      const raf = requestAnimationFrame(() => setDisplayCount(stat.count));
      return () => cancelAnimationFrame(raf);
    }

    let rafId = 0;
    const duration = 1200;
    const startTime = performance.now();

    const step = (now: number) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayCount(Math.round(stat.count * eased));
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [inView, stat.count]);

  const renderIcon = () => {
    switch (stat.icon) {
      case 'target':
        return <Target className="w-6 h-6 text-[#EF00FF]" />;
      case 'shield':
        return <ShieldCheck className="w-6 h-6 text-[#EF00FF]" />;
      case 'bug':
        return <Bug className="w-6 h-6 text-[#EF00FF]" />;
      case 'trophy':
        return <Trophy className="w-6 h-6 text-[#FFD447]" />;
    }
  };

  return (
    <motion.div
      ref={ref}
      initial={{ opacity: 0, y: 12 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.3 }}
      transition={{ duration: 0.5, delay: index * 0.08, ease: MOTION_EASE }}
      className="group relative flex items-center gap-4 px-6 py-4 rounded-xl hover:bg-[#9747FF]/[0.1] transition-colors duration-250"
    >
      <div
        className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 border transition-transform duration-250 group-hover:scale-105 ${
          stat.icon === 'trophy'
            ? 'bg-[#FFD447]/10 border-[#FFD447]/40 shadow-[0_0_16px_rgba(255,212,71,0.18)]'
            : 'bg-[#EF00FF]/10 border-[#EF00FF]/35 shadow-[0_0_16px_rgba(239,0,255,0.18)]'
        }`}
      >
        {renderIcon()}
      </div>

      <div className="min-w-0">
        <div className="font-display text-2xl sm:text-[28px] font-bold text-[#F8F7FC] tracking-tight leading-none">
          {displayCount}
          <span className={stat.icon === 'trophy' ? 'text-[#FFD447]' : 'text-[#EF00FF]'}>
            {stat.suffix}
          </span>
        </div>
        <div className="text-xs sm:text-[13px] text-[#BDB4CA] font-medium mt-1.5 truncate">
          {stat.label}
        </div>
      </div>
    </motion.div>
  );
}

/**
 * Wide glassmorphism achievement statistics panel aligned to the shared 1440px grid.
 */
export default function AchievementStats() {
  return (
    <motion.div
      initial={{ opacity: 0, y: 18 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.25 }}
      transition={{ duration: 0.65, ease: MOTION_EASE }}
      className="relative rounded-2xl bg-gradient-to-r from-[#15071F]/88 via-[#240A38]/75 to-[#15071F]/88 backdrop-blur-xl border border-[#9747FF]/38 shadow-[0_14px_44px_rgba(151,71,255,0.22)] px-2 sm:px-4 py-2"
    >
      {/* Soft Glowing Corner Highlights */}
      <span
        aria-hidden="true"
        className="absolute -top-[1px] -left-[1px] w-4 h-4 border-t-2 border-l-2 border-[#FFD447] rounded-tl-xl shadow-[-2px_-2px_10px_rgba(255,212,71,0.35)] pointer-events-none"
      />
      <span
        aria-hidden="true"
        className="absolute -top-[1px] -right-[1px] w-4 h-4 border-t-2 border-r-2 border-[#EF00FF]/70 rounded-tr-xl pointer-events-none"
      />
      <span
        aria-hidden="true"
        className="absolute -bottom-[1px] -left-[1px] w-4 h-4 border-b-2 border-l-2 border-[#EF00FF]/70 rounded-bl-xl pointer-events-none"
      />
      <span
        aria-hidden="true"
        className="absolute -bottom-[1px] -right-[1px] w-4 h-4 border-b-2 border-r-2 border-[#FFD447] rounded-br-xl shadow-[2px_2px_10px_rgba(255,212,71,0.35)] pointer-events-none"
      />
      {/* Bottom Subtle Neon Glow Line */}
      <span
        aria-hidden="true"
        className="absolute bottom-0 left-12 right-12 h-[1.5px] bg-gradient-to-r from-transparent via-[#EF00FF]/65 to-transparent pointer-events-none"
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-white/10">
        {personalData.heroStats.map((stat, idx) => (
          <CountUpStat key={stat.id} stat={stat} index={idx} />
        ))}
      </div>
    </motion.div>
  );
}
