import React, { useRef } from 'react';
import { motion, useScroll, useTransform } from 'framer-motion';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

const TIMELINE_ITEMS = [
  {
    year: '2024 – 2028',
    title: 'B.E. CSE (Cyber Security)',
    detail: 'Sri Shakthi Institute of Engineering and Technology — offensive & defensive security systems.',
  },
  {
    year: '2025',
    title: 'VAPT & CTF Milestone',
    detail: 'Completed INFO CROFT MSME Cyber Security Internship & 3rd Place at SudoForce CTF.',
  },
  {
    year: '2026',
    title: 'Upstream GHSA Disclosures & AI Security',
    detail: 'Published GHSA security advisories, Python Dev Intern at Unessa Foundation, and AI threat research.',
  },
];

export default function About() {
  const { role, positions, education, location, ctfStats } = personalData;
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const { scrollYProgress } = useScroll({
    target: timelineRef,
    offset: ['start 82%', 'end 60%'],
  });
  const lineScaleY = useTransform(scrollYProgress, [0, 1], [0, 1]);

  return (
    <section
      id="about"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/55 backdrop-blur-[2px] text-[#F8F7FC] relative border-t border-[#9747FF]/20`}
    >
      <div className={LAYOUT_TOKENS.containerClass}>
        <SectionHeading
          eyebrow="Discovery & Background"
          title="About Me"
          className="mb-16"
        />

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          {/* Left Column: Portrait Video Card */}
          <motion.div
            initial={{ opacity: 0, x: -20 }}
            whileInView={{ opacity: 1, x: 0 }}
            viewport={{ once: true, amount: 0.2 }}
            transition={{ duration: 0.6, ease: MOTION_EASE }}
            className="lg:col-span-5 flex flex-col items-center"
          >
            <div className="relative group">
              <div className="absolute -inset-1 bg-gradient-to-r from-[#9747FF] via-[#EF00FF] to-[#FFD447] rounded-3xl blur opacity-30 group-hover:opacity-65 transition duration-500" />
              <div className="relative w-72 sm:w-80 h-96 rounded-2xl overflow-hidden border border-[#9747FF]/40 bg-[#15071F] shadow-2xl">
                <video
                  src="/about_video.mp4"
                  autoPlay
                  loop
                  muted
                  playsInline
                  aria-label={personalData.name}
                  className="w-full h-full object-cover object-center filter brightness-95 contrast-105 group-hover:scale-105 transition-transform duration-500"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#08030F]/92 via-transparent to-transparent" />
                <div className="absolute bottom-4 left-4 right-4">
                  <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#FFD447] font-semibold">
                    Active Security Researcher
                  </span>
                  <p className="font-display text-xl font-bold text-[#F8F7FC] tracking-tight">
                    {personalData.name}
                  </p>
                  <p className="text-[13px] text-[#BDB4CA] font-normal">
                    {education.degree}
                  </p>
                </div>
              </div>
            </div>

            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <span className="px-3.5 py-1.5 rounded-full bg-[#240A38]/80 border border-[#9747FF]/40 text-[#E9D5FF] text-[13px] font-medium">
                {location}
              </span>
              <span className="px-3.5 py-1.5 rounded-full bg-[#15071F]/90 border border-[#FFD447]/40 text-[#FFD447] text-[13px] font-medium inline-flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#FFD447] animate-pulse" />
                Available for Security Roles
              </span>
            </div>
          </motion.div>

          {/* Right Column: Narrative, Scroll-Drawn Timeline & Highlights */}
          <motion.div
            initial={{ opacity: 0, x: 20 }}
            whileInView={{ opacity: 1, x: 0 }}
            viewport={{ once: true, amount: 0.2 }}
            transition={{ duration: 0.6, ease: MOTION_EASE }}
            className="lg:col-span-7 space-y-6"
          >
            <div className="space-y-4 text-[#BDB4CA] leading-[1.75] text-[15px] sm:text-base font-normal">
              <p>
                I am a dedicated <strong className="text-[#F8F7FC] font-semibold">{education.degree}</strong> student at{' '}
                <strong className="text-[#E066FF] font-semibold">{education.institution}</strong>. My path in cybersecurity is fueled by an investigative mindset—understanding systems from the inside out to uncover weaknesses before adversaries do.
              </p>
              <p>
                My hands-on experience bridges{' '}
                <strong className="text-[#FFD447] font-semibold">Vulnerability Assessment &amp; Penetration Testing (VAPT)</strong>, automated DevSecOps workflows, network packet inspection, web security exploitation, and AI-driven security automation.
              </p>
            </div>

            {/* Scroll-Drawn Journey Timeline */}
            <div ref={timelineRef} className="relative pl-6 space-y-4">
              <div
                aria-hidden="true"
                className="absolute left-[7px] top-2 bottom-2 w-[2px] bg-[#9747FF]/20 rounded-full"
              />
              <motion.div
                aria-hidden="true"
                style={{ scaleY: lineScaleY, transformOrigin: 'top' }}
                className="absolute left-[7px] top-2 bottom-2 w-[2px] bg-gradient-to-b from-[#EF00FF] via-[#9747FF] to-[#FFD447] rounded-full shadow-[0_0_10px_rgba(239,0,255,0.55)]"
              />
              {TIMELINE_ITEMS.map((item, idx) => (
                <motion.div
                  key={item.year}
                  initial={{ opacity: 0, x: 16 }}
                  whileInView={{ opacity: 1, x: 0 }}
                  viewport={{ once: true, amount: 0.3 }}
                  transition={{ duration: 0.45, delay: idx * 0.1, ease: MOTION_EASE }}
                  className="relative p-4 rounded-xl bg-[#15071F]/75 border border-[#9747FF]/25 hover:border-[#EF00FF]/50 transition-colors duration-250"
                >
                  <span className="absolute -left-[22px] top-4 w-3 h-3 rounded-full bg-[#EF00FF] border-2 border-[#08030F] shadow-[0_0_10px_#EF00FF]" />
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] font-mono font-bold text-[#FFD447]">{item.year}</span>
                    <span className="text-[#F8F7FC] font-semibold text-sm">{item.title}</span>
                  </div>
                  <p className="text-xs sm:text-[13px] text-[#BDB4CA] mt-1">{item.detail}</p>
                </motion.div>
              ))}
            </div>

            {/* Focus Disciplines */}
            <div className="pt-1">
              <h4 className="font-mono text-xs uppercase tracking-[0.14em] text-[#B975FF] font-semibold mb-3">
                Focus Disciplines
              </h4>
              <div className="flex flex-wrap gap-2">
                <span className="cyber-badge bg-[#240A38] border border-[#EF00FF]/45 text-[#F8F7FC] px-3.5 py-1.5 rounded-lg text-[13px] font-medium cursor-default">
                  {role}
                </span>
                {positions.map((pos) => (
                  <span
                    key={pos}
                    className="cyber-badge bg-[#15071F]/90 border border-[#9747FF]/30 text-[#E9D5FF] px-3.5 py-1.5 rounded-lg text-[13px] font-medium cursor-default"
                  >
                    {pos}
                  </span>
                ))}
              </div>
            </div>

            {/* Key CTF & Practical Highlights Boxes */}
            <div className="pt-2 grid grid-cols-2 sm:grid-cols-3 gap-4">
              <div className="cyber-card p-5 rounded-xl space-y-1.5 group">
                <span className="cyber-corner cyber-corner-tl" />
                <span className="cyber-corner cyber-corner-br" />
                <div className="font-display text-2xl sm:text-[26px] font-bold text-[#EF00FF] tracking-tight">
                  {ctfStats.tryHackMe}
                </div>
                <div className="text-[13px] text-[#BDB4CA] font-medium">TryHackMe Challenges</div>
              </div>
              <div className="cyber-card p-5 rounded-xl space-y-1.5 group">
                <span className="cyber-corner cyber-corner-tl" />
                <span className="cyber-corner cyber-corner-br" />
                <div className="font-display text-2xl sm:text-[26px] font-bold text-[#B975FF] tracking-tight">
                  {ctfStats.picoCTF}
                </div>
                <div className="text-[13px] text-[#BDB4CA] font-medium">picoCTF Solved</div>
              </div>
              <div className="cyber-card cyber-card-gold p-5 rounded-xl space-y-1.5 col-span-2 sm:col-span-1 group">
                <span className="cyber-corner cyber-corner-tl" />
                <span className="cyber-corner cyber-corner-br" />
                <div className="font-display text-2xl sm:text-[26px] font-bold text-[#FFD447] tracking-tight">
                  3rd Place
                </div>
                <div className="text-[13px] text-[#BDB4CA] font-medium">SudoForce CTF Award</div>
              </div>
            </div>

            {/* Quick Contact & Action */}
            <div className="pt-2 flex flex-wrap items-center gap-4">
              <a
                href="#contact"
                className="btn-light-shine px-6 py-2.5 rounded-full bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] font-semibold text-[14.5px] shadow-[0_6px_24px_rgba(239,0,255,0.32)] hover:shadow-[0_8px_30px_rgba(239,0,255,0.5)] hover:-translate-y-0.5 transition-all duration-250"
              >
                Get in Touch
              </a>
              <a
                href="/resume.pdf"
                download="Siva_Prasath_L_Resume.pdf"
                className="btn-gold-outline px-6 py-2.5 rounded-full border border-[#FFD447]/60 hover:border-[#FFD447] hover:bg-[#FFD447]/10 text-[#FFD447] hover:text-[#F8F7FC] font-semibold text-[14.5px] transition-all duration-250 flex items-center gap-2"
              >
                <span>Download Resume</span>
                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
                </svg>
              </a>
            </div>
          </motion.div>
        </div>
      </div>
    </section>
  );
}
