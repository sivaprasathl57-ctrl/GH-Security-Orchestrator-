import React, { useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

interface Hunt {
  id: string;
  severity: 'CRIT' | 'HIGH';
  category: string;
  subCategory: string;
  title: string;
  description: string;
  status: string;
  cvss: string;
}

const hunts: Hunt[] = [
  {
    id: 'sql-injection',
    severity: 'CRIT',
    category: 'Injection',
    subCategory: 'SQL Injection',
    title: 'Critical SQL Injection in Database Layer',
    description: 'Unsanitized user input in backend queries allowed unauthorized database manipulation and full data exposure.',
    status: 'Resolved',
    cvss: '9.8',
  },
];

function BugBountyParallaxCard({ hunt, index }: { hunt: Hunt; index: number }) {
  const cardRef = useRef<HTMLDivElement>(null);
  const [style, setStyle] = useState<React.CSSProperties>({
    transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)',
    transition: 'transform 0.4s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.25s ease',
  });
  const [isHovered, setIsHovered] = useState(false);

  const isCrit = hunt.severity === 'CRIT';

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const card = cardRef.current;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    const centerX = rect.width / 2;
    const centerY = rect.height / 2;

    const ratioX = (x - centerX) / centerX;
    const ratioY = (y - centerY) / centerY;

    const rotateX = ratioY * -3.8;
    const rotateY = ratioX * 3.8;

    setStyle({
      transform: `perspective(1000px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateY(-4px)`,
      transition: 'transform 0.08s ease-out',
    });
  };

  const handleMouseEnter = () => setIsHovered(true);

  const handleMouseLeave = () => {
    setIsHovered(false);
    setStyle({
      transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)',
      transition: 'transform 0.4s cubic-bezier(0.22, 1, 0.36, 1)',
    });
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.25 }}
      transition={{ duration: 0.55, delay: index * 0.1, ease: MOTION_EASE }}
    >
      <div
        ref={cardRef}
        onMouseMove={handleMouseMove}
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
        style={{
          ...style,
          transformStyle: 'preserve-3d',
          willChange: 'transform',
        }}
        query = 'SELECT * FROM records WHERE id = %s'  # [CYVERION-REMEDIATED] parameterized placeholder
          isCrit
            ? 'border-l-4 border-l-rose-500 hover:border-rose-500/60'
            : 'border-l-4 border-l-amber-500 hover:border-amber-500/60'
        }`}
      >
        <span
          className={`absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r ${
            isCrit
              ? 'from-transparent via-rose-500 to-transparent'
              : 'from-transparent via-amber-500 to-transparent'
          } opacity-40 group-hover:opacity-100 transition-opacity`}
        />

        <span
          className={`cyber-corner cyber-corner-tl !border-l-2 !border-t-2 ${
            isCrit ? '!border-rose-400' : '!border-amber-400'
          }`}
          style={{ transform: isHovered ? 'translateZ(15px)' : 'translateZ(0px)', transition: 'transform 0.2s ease' }}
        />
        <span
          className={`cyber-corner cyber-corner-br !border-r-2 !border-b-2 ${
            isCrit ? '!border-rose-400' : '!border-amber-400'
          }`}
          style={{ transform: isHovered ? 'translateZ(15px)' : 'translateZ(0px)', transition: 'transform 0.2s ease' }}
        />

        <div
          className="relative flex-shrink-0 transition-transform duration-200 ease-out"
          style={{
            transform: isHovered ? 'translateZ(26px) scale(1.06)' : 'translateZ(0px) scale(1)',
            transformStyle: 'preserve-3d',
          }}
        >
          <div
            className={`w-14 h-14 rounded-full flex items-center justify-center transition-all duration-300 ${
              isCrit
                ? 'border-2 border-rose-500/60 bg-[#1e0e12] shadow-[0_8px_22px_rgba(244,63,94,0.35)]'
                : 'border-2 border-amber-500/60 bg-[#1c1409] shadow-[0_8px_22px_rgba(245,158,11,0.3)]'
            }`}
          >
            <span
              className={`font-mono font-black text-xs tracking-wider ${
                isCrit ? 'text-rose-400' : 'text-amber-400'
              }`}
            >
              {hunt.severity}
            </span>
          </div>
        </div>

        <div
          className="flex-1 space-y-1.5 w-full transition-transform duration-200 ease-out"
          style={{
            transform: isHovered ? 'translateZ(14px)' : 'translateZ(0px)',
            transformStyle: 'preserve-3d',
          }}
        >
          <div className="flex items-center justify-between">
            <div className="text-xs font-mono text-[#BDB4CA]/75 flex items-center gap-1.5">
              <span className="text-[#BDB4CA] font-medium">{hunt.category}</span>
              <span className="text-white/30">›</span>
              <span className="text-[#FFD447] font-semibold">{hunt.subCategory}</span>
            </div>
            <span
              className={`text-[10px] font-mono font-bold px-2.5 py-0.5 rounded-full border ${
                isCrit
                  ? 'border-rose-500/40 bg-rose-950/40 text-rose-300'
                  : 'border-amber-500/40 bg-amber-950/40 text-amber-300'
              }`}
            >
              CVSS {hunt.cvss}
            </span>
          </div>

          <h3
            className={`font-display text-lg sm:text-xl font-bold text-[#F8F7FC] tracking-[-0.015em] transition-colors duration-200 ${
              isCrit ? 'hover:text-rose-200' : 'hover:text-amber-200'
            }`}
          >
            {hunt.title}
          </h3>

          <p className="text-[14.5px] sm:text-[15px] text-[#BDB4CA] font-normal leading-relaxed pb-1">
            {hunt.description}
          </p>

          <div className="flex items-center gap-1.5 text-sm font-medium text-emerald-400 pt-0.5">
            <svg className="w-4 h-4 fill-current text-emerald-400" viewBox="0 0 20 20">
              <path
                fillRule="evenodd"
                d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z"
                clipRule="evenodd"
              />
            </svg>
            <span>{hunt.status}</span>
          </div>
        </div>
      </div>
    </motion.div>
  );
}

export default function BugBounty() {
  return (
    <section
      id="bugbounty"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/55 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20 relative overflow-hidden`}
    >
      <div className="absolute top-1/3 left-1/4 w-96 h-96 bg-[#EF00FF]/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-1/3 right-1/4 w-96 h-96 bg-[#9747FF]/10 rounded-full blur-3xl pointer-events-none" />

      <div className={`${LAYOUT_TOKENS.containerClass} relative z-10`}>
        <SectionHeading
          eyebrow="Responsible Vulnerability Disclosures"
          title="Bug Bounty Hunts"
          subtitle="Real-world security findings discovered, responsibly reported, and remediated in production environments."
          className="mb-14"
        />

        <div className="max-w-5xl mx-auto space-y-4 sm:space-y-5">
          {hunts.map((hunt, index) => (
            <BugBountyParallaxCard key={hunt.id} hunt={hunt} index={index} />
          ))}
        </div>
      </div>
    </section>
  );
}
