import React from 'react';
import { motion } from 'framer-motion';
import {
  BrainCircuit,
  Cloud,
  Code2,
  Crosshair,
  Database,
  Globe,
  Search,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';
import SkillsMarquee from './SkillsMarquee';

const serviceAreas = [
  {
    title: 'VAPT & Penetration Testing',
    icon: <Crosshair className="w-7 h-7 text-[#EF00FF]" />,
    badge: 'Offensive Security',
    description:
      'Identifying vulnerabilities across web applications, networks, and system services using structured reconnaissance, manual exploitation, and industry-standard security tools.',
    highlights: ['OWASP Top 10 Exploitation', 'Burp Suite Analysis', 'Vulnerability Prioritization', 'Remediation Roadmaps'],
  },
  {
    title: 'Network Defense & Protocol Analysis',
    icon: <Globe className="w-7 h-7 text-[#B975FF]" />,
    badge: 'Infrastructure Security',
    description:
      'Packet inspection, protocol verification, dynamic iptables firewall segmentation, and network reconnaissance to secure critical environments against lateral movement.',
    highlights: ['Nmap Advanced Scripting', 'Wireshark Packet Analysis', 'Dynamic Firewall Isolation', 'Port Security Hardening'],
  },
  {
    title: 'DevSecOps & Security Automation',
    icon: <Zap className="w-7 h-7 text-[#FFD447]" />,
    badge: 'Automation & CI/CD',
    description:
      'Integrating security analysis into continuous deployment pipelines with custom Python scanning daemons, Docker container auditing, and automated compliance gates.',
    highlights: ['CI/CD Pipeline Security', 'Docker & Container Hardening', 'Automated CVE Scanners', 'Bash / Python Security Tooling'],
  },
  {
    title: 'Security Research & OSINT',
    icon: <Search className="w-7 h-7 text-[#EF00FF]" />,
    badge: 'Threat Intelligence',
    description:
      'Conducting open-source intelligence research, tracking digital footprints, social engineering defense, and authoring peer-reviewed security research papers.',
    highlights: ['OSINT Data Correlation', 'Social Engineering Defense', 'Published Academic Research', 'Threat Actor Profiling'],
  },
];

export default function Skills() {
  const { skills } = personalData;

  const skillGroups = [
    {
      title: 'Offensive Security',
      icon: <Terminal className="w-4 h-4 text-[#EF00FF]" />,
      accentClass: 'text-[#EF00FF]',
      pillClass: 'border-[#EF00FF]/35 text-[#F5D0FE] bg-[#240A38]/75',
      items: skills.tools,
    },
    {
      title: 'Defensive Security',
      icon: <ShieldCheck className="w-4 h-4 text-[#B975FF]" />,
      accentClass: 'text-[#B975FF]',
      pillClass: 'border-[#9747FF]/35 text-[#E9D5FF] bg-[#240A38]/75',
      items: skills.concepts,
    },
    {
      title: 'Programming',
      icon: <Code2 className="w-4 h-4 text-[#FFD447]" />,
      accentClass: 'text-[#FFD447]',
      pillClass: 'border-[#FFD447]/35 text-[#FEF08A] bg-[#240A38]/75',
      items: skills.programming,
    },
    {
      title: 'Databases',
      icon: <Database className="w-4 h-4 text-[#E066FF]" />,
      accentClass: 'text-[#E066FF]',
      pillClass: 'border-[#9747FF]/40 text-[#E9D5FF] bg-[#240A38]/75',
      items: skills.databases,
    },
    {
      title: 'Cloud & DevSecOps',
      icon: <Cloud className="w-4 h-4 text-[#FFD447]" />,
      accentClass: 'text-[#FFD447]',
      pillClass: 'border-[#FFD447]/30 text-[#FDE68A] bg-[#240A38]/75',
      items: skills.devops,
    },
    {
      title: 'AI Security',
      icon: <BrainCircuit className="w-4 h-4 text-[#EF00FF]" />,
      accentClass: 'text-[#EF00FF]',
      pillClass: 'border-[#EF00FF]/35 text-[#F5D0FE] bg-[#240A38]/75',
      items: skills.aiSecurity,
    },
  ];

  return (
    <section
      id="skills"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/55 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20`}
    >
      <div className={LAYOUT_TOKENS.containerClass}>
        <SectionHeading
          eyebrow="Specialized Services & Skills"
          title="What I Bring To The Field"
          subtitle="Blending offensive testing with defensive automation to safeguard modern enterprise applications."
          className="mb-12"
        />
      </div>

      {/* Infinite Skills Marquee */}
      <div className="w-full mb-16">
        <SkillsMarquee />
      </div>

      <div className={`${LAYOUT_TOKENS.containerClass} space-y-16`}>
        {/* 4 Core Pillars */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
          {serviceAreas.map((area, idx) => (
            <motion.div
              key={area.title}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true, amount: 0.2 }}
              transition={{ duration: 0.55, delay: idx * 0.08, ease: MOTION_EASE }}
              className="cyber-card p-8 rounded-3xl flex flex-col justify-between group"
            >
              <span className="cyber-corner cyber-corner-tl" />
              <span className="cyber-corner cyber-corner-tr" />
              <span className="cyber-corner cyber-corner-bl" />
              <span className="cyber-corner cyber-corner-br" />

              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="w-12 h-12 rounded-2xl bg-[#240A38] border border-[#9747FF]/40 flex items-center justify-center group-hover:scale-105 transition-transform duration-200">
                    {area.icon}
                  </div>
                  <span className="cyber-badge px-3 py-1 rounded-full text-xs font-mono font-semibold bg-[#240A38]/80 border border-[#9747FF]/40 text-[#E9D5FF]">
                    {area.badge}
                  </span>
                </div>
                <h3 className="font-display text-xl sm:text-[22px] font-bold tracking-[-0.015em] text-[#F8F7FC] group-hover:text-[#FFD447] transition-colors">
                  {area.title}
                </h3>
                <p className="text-[#BDB4CA] text-[14.5px] sm:text-[15px] leading-relaxed font-normal">
                  {area.description}
                </p>
              </div>

              <div className="pt-6 mt-6 border-t border-white/10">
                <ul className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[13.5px] text-[#BDB4CA]">
                  {area.highlights.map((h, i) => (
                    <li key={i} className="flex items-center gap-2 group/item">
                      <span className="text-[#FFD447]">✓</span>
                      <span className="group-hover/item:text-[#F8F7FC] transition-colors">{h}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </motion.div>
          ))}
        </div>

        {/* 6 Grouped Skill Categories */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.15 }}
          transition={{ duration: 0.6, ease: MOTION_EASE }}
          className="cyber-card p-8 rounded-3xl space-y-6"
        >
          <span className="cyber-corner cyber-corner-tl" />
          <span className="cyber-corner cyber-corner-tr" />
          <span className="cyber-corner cyber-corner-bl" />
          <span className="cyber-corner cyber-corner-br" />

          <h3 className="font-display text-xl font-bold tracking-[-0.015em] text-[#F8F7FC] flex items-center gap-2.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#FFD447] shadow-[0_0_10px_#FFD447]" />
            Hands-on Technical Toolkit
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
            {skillGroups.map((grp, idx) => (
              <motion.div
                key={grp.title}
                initial={{ opacity: 0, y: 16 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.2 }}
                transition={{ duration: 0.45, delay: idx * 0.06, ease: MOTION_EASE }}
                className="p-5 rounded-2xl bg-[#08030F]/75 border border-[#9747FF]/25 hover:border-[#EF00FF]/55 transition-colors duration-250 space-y-3"
              >
                <div className="flex items-center gap-2">
                  {grp.icon}
                  <h4 className={`font-mono text-xs uppercase tracking-[0.14em] font-semibold ${grp.accentClass}`}>
                    {grp.title}
                  </h4>
                </div>
                <div className="flex flex-wrap gap-2">
                  {grp.items.map((item) => (
                    <span
                      key={item}
                      className={`cyber-badge px-3 py-1 rounded-lg text-[12.5px] font-mono border cursor-default ${grp.pillClass}`}
                    >
                      {item}
                    </span>
                  ))}
                </div>
              </motion.div>
            ))}
          </div>
        </motion.div>
      </div>
    </section>
  );
}
