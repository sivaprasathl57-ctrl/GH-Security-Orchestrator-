import React from 'react';
import {
  Bot,
  Bug,
  Cloud,
  Code2,
  Container,
  Crosshair,
  Database,
  FileCode,
  Flame,
  GitBranch,
  KeyRound,
  Layers,
  Lock,
  Network,
  Radar,
  Search,
  Shield,
  Terminal,
  Workflow,
} from 'lucide-react';

export interface SkillItem {
  name: string;
  category: string;
  accent: 'blue' | 'gold';
  icon: React.ReactNode;
}

/**
 * =========================================================================
 * 1. TOOLKIT DATA LISTS (28 ITEMS ACROSS SECURITY & ENGINEERING)
 * Synced with portfolio.ts Hands-on Technical Toolkit & Project Stack
 * =========================================================================
 */
const OFFENSIVE_SECURITY_SKILLS: SkillItem[] = [
  {
    name: 'Kali Linux',
    category: 'Security Tools',
    accent: 'gold',
    icon: <Terminal className="w-4 h-4" />,
  },
  {
    name: 'Burp Suite',
    category: 'Security Tools',
    accent: 'gold',
    icon: <Shield className="w-4 h-4" />,
  },
  {
    name: 'Nmap',
    category: 'Security Tools',
    accent: 'blue',
    icon: <Radar className="w-4 h-4" />,
  },
  {
    name: 'Metasploit',
    category: 'Security Tools',
    accent: 'blue',
    icon: <Crosshair className="w-4 h-4" />,
  },
  {
    name: 'Wireshark',
    category: 'Security Tools',
    accent: 'blue',
    icon: <Network className="w-4 h-4" />,
  },
  {
    name: 'John the Ripper',
    category: 'Security Tools',
    accent: 'gold',
    icon: <KeyRound className="w-4 h-4" />,
  },
  {
    name: 'OWASP Top 10',
    category: 'Methodologies',
    accent: 'gold',
    icon: <Lock className="w-4 h-4" />,
  },
  {
    name: 'VAPT',
    category: 'Methodologies',
    accent: 'blue',
    icon: <Bug className="w-4 h-4" />,
  },
  {
    name: 'Penetration Testing',
    category: 'Methodologies',
    accent: 'gold',
    icon: <Flame className="w-4 h-4" />,
  },
  {
    name: 'Reconnaissance',
    category: 'Methodologies',
    accent: 'blue',
    icon: <Search className="w-4 h-4" />,
  },
  {
    name: 'Privilege Escalation',
    category: 'Methodologies',
    accent: 'gold',
    icon: <Layers className="w-4 h-4" />,
  },
  {
    name: 'Web Security',
    category: 'Methodologies',
    accent: 'blue',
    icon: <Shield className="w-4 h-4" />,
  },
  {
    name: 'Network Security',
    category: 'Methodologies',
    accent: 'gold',
    icon: <Network className="w-4 h-4" />,
  },
  {
    name: 'CTF Methodology',
    category: 'Methodologies',
    accent: 'blue',
    icon: <Crosshair className="w-4 h-4" />,
  },
];

const DEVSECOPS_CODE_SKILLS: SkillItem[] = [
  {
    name: 'Python',
    category: 'Programming',
    accent: 'blue',
    icon: (
      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
        <path d="M12 2C6.48 2 6.5 4.38 6.5 4.38v2.32H12v.75H4.25S2 7.37 2 12c0 4.62 1.97 4.54 1.97 4.54h1.17v-1.6s-.06-1.9 1.88-1.9h5.18s1.8.03 1.8-1.74V6.16S14.28 2 12 2zm-1.84 1.55c.43 0 .78.35.78.78s-.35.78-.78.78-.78-.35-.78-.78.35-.78.78-.78zM12 22c5.52 0 5.5-2.38 5.5-2.38v-2.32H12v-.75h7.75S22 16.63 22 12c0-4.62-1.97-4.54-1.97-4.54h-1.17v1.6s.06 1.9-1.88 1.9h-5.18s-1.8-.03-1.8 1.74v5.14s-.28 4.16 2 4.16zm1.84-1.55c-.43 0-.78-.35-.78-.78s.35-.78.78-.78.78.35.78.78-.35.78-.78.78z" />
      </svg>
    ),
  },
  {
    name: 'Bash',
    category: 'Programming',
    accent: 'gold',
    icon: <Terminal className="w-4 h-4" />,
  },
  {
    name: 'Java',
    category: 'Programming',
    accent: 'blue',
    icon: <Code2 className="w-4 h-4" />,
  },
  {
    name: 'SQL',
    category: 'Programming',
    accent: 'gold',
    icon: <Database className="w-4 h-4" />,
  },
  {
    name: 'JavaScript',
    category: 'Programming',
    accent: 'blue',
    icon: <FileCode className="w-4 h-4" />,
  },
  {
    name: 'Docker',
    category: 'DevOps & Cloud',
    accent: 'blue',
    icon: <Container className="w-4 h-4" />,
  },
  {
    name: 'Jenkins',
    category: 'DevOps & Cloud',
    accent: 'gold',
    icon: <Workflow className="w-4 h-4" />,
  },
  {
    name: 'Git & GitHub',
    category: 'DevOps & Cloud',
    accent: 'blue',
    icon: <GitBranch className="w-4 h-4" />,
  },
  {
    name: 'CI/CD',
    category: 'DevOps & Cloud',
    accent: 'gold',
    icon: <Workflow className="w-4 h-4" />,
  },
  {
    name: 'AWS Security',
    category: 'DevOps & Cloud',
    accent: 'gold',
    icon: <Cloud className="w-4 h-4" />,
  },
  {
    name: 'Security Automation',
    category: 'DevOps & Cloud',
    accent: 'blue',
    icon: <Bot className="w-4 h-4" />,
  },
  {
    name: 'React',
    category: 'Frontend',
    accent: 'blue',
    icon: (
      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <ellipse cx="12" cy="12" rx="10" ry="4.5" />
        <ellipse cx="12" cy="12" rx="10" ry="4.5" transform="rotate(60 12 12)" />
        <ellipse cx="12" cy="12" rx="10" ry="4.5" transform="rotate(120 12 12)" />
        <circle cx="12" cy="12" r="1.5" fill="currentColor" />
      </svg>
    ),
  },
  {
    name: 'Node.js',
    category: 'Backend',
    accent: 'gold',
    icon: (
      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M12 2.5 3.5 7.4v9.2L12 21.5l8.5-4.9V7.4L12 2.5z" />
        <path d="M12 2.5v19" />
      </svg>
    ),
  },
  {
    name: 'Ollama',
    category: 'AI Security',
    accent: 'blue',
    icon: <Bot className="w-4 h-4" />,
  },
];

function SkillChipBadge({
  skill,
  className = '',
}: {
  skill: SkillItem;
  className?: string;
}) {
  const isGold = skill.accent === 'gold';
  return (
    <div
      className={`skill-chip ${isGold ? 'chip-gold' : 'chip-blue'} flex items-center gap-2 sm:gap-2.5 px-3 py-1.5 sm:px-4 sm:py-2 rounded-full select-none cursor-pointer flex-shrink-0 text-gray-200 ${className}`}
    >
        <span
          className={`${
            isGold ? 'text-[#FFD447]' : 'text-[#EF00FF]'
          } opacity-95 transition-transform duration-300 flex-shrink-0`}
        >
        {skill.icon}
      </span>
      <span className="text-xs font-semibold tracking-wider uppercase font-sans whitespace-nowrap">
        {skill.name}
      </span>
    </div>
  );
}

/**
 * Continuous horizontal flowing string / marquee row.
 */
function MarqueeTrack({
  items,
  reverse = false,
  lineAccent = 'cyan',
}: {
  items: SkillItem[];
  reverse?: boolean;
  lineAccent?: 'cyan' | 'purple';
}) {
  return (
    <div className="skills-marquee-container relative w-full overflow-hidden">
      {/* Subtle horizontal glowing string line behind the flowing chips */}
      <div
        aria-hidden="true"
        className={`pointer-events-none absolute inset-x-0 top-1/2 -translate-y-1/2 h-px ${
          lineAccent === 'cyan'
            ? 'bg-gradient-to-r from-transparent via-[#EF00FF]/45 to-transparent'
            : 'bg-gradient-to-r from-transparent via-[#FFD447]/40 to-transparent'
        }`}
      />
      <div className="skills-marquee-mask overflow-hidden w-full py-1.5 relative z-10">
        <div
          className={`skills-marquee-track ${
            reverse ? 'skills-marquee-reverse' : ''
          }`}
        >
          {[0, 1].map((copyIndex) => (
            <div
              key={`marquee-group-${copyIndex}`}
              aria-hidden={copyIndex === 1}
              className="flex items-center gap-3 sm:gap-4 pr-3 sm:pr-4 shrink-0"
            >
              {items.map((skill, index) => (
                <SkillChipBadge
                  key={`skill-${copyIndex}-${index}`}
                  skill={skill}
                />
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default function SkillsMarquee() {
  return (
    <>
      <style>{`
        :root {
          --marquee-duration: 34s;
        }

        @keyframes infiniteScroll {
          0% {
            transform: translateX(0);
          }
          100% {
            transform: translateX(-50%);
          }
        }

        .skills-marquee-track {
          display: flex;
          width: max-content;
          will-change: transform;
          animation: infiniteScroll var(--marquee-duration) linear infinite;
        }

        .skills-marquee-reverse {
          animation-direction: reverse;
        }

        .skills-marquee-container:hover .skills-marquee-track {
          animation-play-state: paused;
        }

        @media (prefers-reduced-motion: reduce) {
          .skills-marquee-track {
            animation: none;
            overflow-x: auto;
            width: auto;
          }
        }

        .skills-marquee-mask {
          mask-image: linear-gradient(
            to right,
            transparent 0%,
            black 4%,
            black 96%,
            transparent 100%
          );
          -webkit-mask-image: linear-gradient(
            to right,
            transparent 0%,
            black 4%,
            black 96%,
            transparent 100%
          );
        }

        .skill-chip {
          background: rgba(21, 7, 31, 0.85);
          backdrop-filter: blur(10px);
          -webkit-backdrop-filter: blur(10px);
          border: 1px solid rgba(151, 71, 255, 0.3);
          transition: background 0.25s ease, border-color 0.25s ease, box-shadow 0.25s ease, color 0.25s ease;
        }

        .skill-chip.chip-blue:hover {
          background: rgba(239, 0, 255, 0.14);
          border-color: rgba(239, 0, 255, 0.65);
          color: #F8F7FC;
          box-shadow: 0 0 22px rgba(239, 0, 255, 0.35), inset 0 0 10px rgba(151, 71, 255, 0.2);
        }

        .skill-chip.chip-gold:hover {
          background: rgba(255, 212, 71, 0.14);
          border-color: rgba(255, 212, 71, 0.65);
          color: #F8F7FC;
          box-shadow: 0 0 22px rgba(255, 212, 71, 0.35), inset 0 0 10px rgba(255, 193, 7, 0.2);
        }
      `}</style>

      <div className="w-full py-2 space-y-3 relative">
        <MarqueeTrack items={OFFENSIVE_SECURITY_SKILLS} lineAccent="cyan" />
        <MarqueeTrack items={DEVSECOPS_CODE_SKILLS} reverse lineAccent="purple" />
      </div>
    </>
  );
}
