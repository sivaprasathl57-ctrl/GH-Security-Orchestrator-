import React, { useState, useRef } from 'react';
import { motion } from 'framer-motion';
import { ArrowUpRight, BedDouble, Brain, Cpu, Flame, Shield, Target } from 'lucide-react';
import type { Project } from '../data/portfolio';
import { MOTION_EASE } from '../styles/theme';

interface ProjectCardProps {
  project: Project;
  index: number;
  onSelect: (project: Project) => void;
  variant?: 'compact' | 'detailed';
}

/**
 * Interactive Cybersecurity Project Card with:
 * - Restrained 3D hover tilt
 * - Animated cursor-following border highlight + inner spotlight
 * - Smooth icon glow & subtle card elevation
 * - Consistent card heights and animated technology tags
 */
export default function ProjectCard({
  project,
  index,
  onSelect,
  variant = 'compact',
}: ProjectCardProps) {
  const cardRef = useRef<HTMLButtonElement | null>(null);
  const [tiltStyle, setTiltStyle] = useState<React.CSSProperties>({
    transform: 'perspective(950px) rotateX(0deg) rotateY(0deg) translateY(0px)',
    transition: 'transform 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
  });
  const [spot, setSpot] = useState({ x: 50, y: 50, active: false });

  const isGold = project.accent === 'gold';

  const handleMouseMove = (e: React.MouseEvent<HTMLButtonElement>) => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }
    const el = cardRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const rx = ((y - rect.height / 2) / (rect.height / 2)) * -3.5;
    const ry = ((x - rect.width / 2) / (rect.width / 2)) * 3.5;

    setTiltStyle({
      transform: `perspective(950px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg) translateY(-4px)`,
      transition: 'transform 0.08s ease-out',
    });
    setSpot({ x: (x / rect.width) * 100, y: (y / rect.height) * 100, active: true });
  };

  const handleMouseLeave = () => {
    setTiltStyle({
      transform: 'perspective(950px) rotateX(0deg) rotateY(0deg) translateY(0px)',
      transition: 'transform 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
    });
    setSpot((prev) => ({ ...prev, active: false }));
  };

  const renderIcon = () => {
    switch (project.id) {
      case 'ihms-hostel-management':
        return <BedDouble className="w-6 h-6 text-[#FFD447]" />;
      case 'vulnerability-research':
        return <Target className="w-6 h-6 text-[#EF00FF]" />;
      case 'cyverion':
        return <Cpu className="w-6 h-6 text-[#EF00FF]" />;
      case 'voice-firewall':
        return <Flame className="w-6 h-6 text-[#FFD447]" />;
      case 'neuroveil':
        return <Brain className="w-6 h-6 text-[#B975FF]" />;
      default:
        return <Shield className="w-6 h-6 text-[#EF00FF]" />;
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.2 }}
      transition={{ duration: 0.55, delay: index * 0.09, ease: MOTION_EASE }}
      className="h-full"
    >
      <button
        ref={cardRef}
        type="button"
        onClick={() => onSelect(project)}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        style={{ ...tiltStyle, transformStyle: 'preserve-3d', willChange: 'transform' }}
        className={`cyber-card ${
          isGold ? 'cyber-card-gold' : ''
        } w-full h-full text-left ${
          variant === 'detailed' ? 'rounded-3xl p-6 sm:p-7 flex-col justify-between' : 'rounded-2xl p-6 flex-col justify-between'
        } flex group cursor-pointer`}
      >
        {/* Cursor-Following Border Highlight */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-[inherit] p-[1.5px] transition-opacity duration-250"
          style={{
            opacity: spot.active ? 1 : 0,
            background: `radial-gradient(240px circle at ${spot.x}% ${spot.y}%, ${
              isGold ? 'rgba(255, 212, 71, 0.9)' : 'rgba(239, 0, 255, 0.9)'
            }, transparent 70%)`,
            WebkitMask:
              'linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0)',
            WebkitMaskComposite: 'xor',
            maskComposite: 'exclude',
          }}
        />

        {/* Cursor-Following Subtle Inner Radial Glow */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 transition-opacity duration-300"
          style={{
            opacity: spot.active ? 1 : 0,
            background: `radial-gradient(320px circle at ${spot.x}% ${spot.y}%, ${
              isGold ? 'rgba(255, 212, 71, 0.12)' : 'rgba(239, 0, 255, 0.12)'
            }, transparent 65%)`,
          }}
        />

        {variant === 'detailed' && (
          <>
            <span className="cyber-corner cyber-corner-tl" />
            <span className="cyber-corner cyber-corner-tr" />
            <span className="cyber-corner cyber-corner-bl" />
            <span className="cyber-corner cyber-corner-br" />
          </>
        )}

        {/* Top Section */}
        <div className="relative z-10 flex items-start gap-4 w-full">
          <div
            className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 border transition-all duration-250 group-hover:scale-105 ${
              isGold
                ? 'bg-[#FFD447]/10 border-[#FFD447]/45 shadow-[0_0_16px_rgba(255,212,71,0.18)] group-hover:shadow-[0_0_24px_rgba(255,212,71,0.42)]'
                : 'bg-[#9747FF]/15 border-[#EF00FF]/45 shadow-[0_0_16px_rgba(239,0,255,0.2)] group-hover:shadow-[0_0_24px_rgba(239,0,255,0.45)]'
            }`}
          >
            {renderIcon()}
          </div>

          <div className="flex-1 min-w-0 space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                {variant === 'detailed' && (
                  <div className="text-[11px] font-mono uppercase tracking-[0.14em] text-[#B975FF] mb-1">
                    {project.filterCategory}
                  </div>
                )}
                <h3 className="font-display text-base sm:text-[17px] font-bold text-[#F8F7FC] group-hover:text-[#FFD447] transition-colors duration-200 leading-snug">
                  {project.title}
                </h3>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {variant === 'detailed' && (
                  <span className="text-[11px] font-mono text-[#FFD447] px-2.5 py-0.5 rounded-full bg-[#240A38]/80 border border-[#9747FF]/35">
                    {project.number}
                  </span>
                )}
                <ArrowUpRight
                  className={`w-4 h-4 mt-0.5 transition-transform duration-250 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 ${
                    isGold ? 'text-[#FFD447]' : 'text-[#FFD447]/90 group-hover:text-[#EF00FF]'
                  }`}
                />
              </div>
            </div>

            <p className="text-[13px] sm:text-[13.5px] text-[#BDB4CA] leading-relaxed line-clamp-2">
              {variant === 'detailed' ? project.description : project.shortDescription}
            </p>
          </div>
        </div>

        {/* Bottom Technology Tags & Details Cue */}
        <div className="relative z-10 pt-4 mt-4 border-t border-white/10 flex flex-col gap-3 w-full">
          <div className="flex flex-wrap items-center gap-1.5">
            {(variant === 'detailed' ? project.technologies.slice(0, 5) : project.technologies).map(
              (tech) => (
                <span
                  key={tech}
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono border transition-all duration-200 group-hover:-translate-y-0.5 ${
                    isGold
                      ? 'bg-[#240A38]/80 border-[#FFD447]/30 text-[#FDE68A] group-hover:border-[#FFD447]/65'
                      : 'bg-[#240A38]/80 border-[#9747FF]/35 text-[#E9D5FF] group-hover:border-[#EF00FF]/65'
                  }`}
                >
                  {tech}
                </span>
              )
            )}
          </div>

          {variant === 'detailed' && (
            <div className="flex items-center justify-between text-xs font-mono text-[#BDB4CA]/85 group-hover:text-[#FFD447] transition-colors">
              <span>{project.status}</span>
              <span>Inspect Architecture →</span>
            </div>
          )}
        </div>
      </button>
    </motion.div>
  );
}
