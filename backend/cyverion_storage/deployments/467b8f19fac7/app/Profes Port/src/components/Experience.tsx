import React, { useState, useRef } from 'react';
import { motion, useScroll, useTransform } from 'framer-motion';
import { personalData, type Experience as ExperienceType } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

function ExperienceCard({
  exp,
  index,
  onOpenCertModal,
}: {
  exp: ExperienceType;
  index: number;
  onOpenCertModal: (imgUrl: string) => void;
}) {
  const isInfoCroft = exp.id === 'info-croft';
  const cardRef = useRef<HTMLDivElement>(null);
  const [mousePos, setMousePos] = useState({ x: 0, y: 0, isHovered: false });
  const [tiltStyle, setTiltStyle] = useState<React.CSSProperties>({
    transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)',
    transition: 'transform 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
  });

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const card = cardRef.current;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    setMousePos({ x, y, isHovered: true });

    const ratioX = (x - rect.width / 2) / (rect.width / 2);
    const ratioY = (y - rect.height / 2) / (rect.height / 2);
    setTiltStyle({
      transform: `perspective(1000px) rotateX(${(ratioY * -3.5).toFixed(2)}deg) rotateY(${(
        ratioX * 3.5
      ).toFixed(2)}deg) translateY(-4px)`,
      transition: 'transform 0.08s ease-out',
    });
  };

  const handleMouseLeave = () => {
    setMousePos((prev) => ({ ...prev, isHovered: false }));
    setTiltStyle({
      transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)',
      transition: 'transform 0.35s cubic-bezier(0.22, 1, 0.36, 1)',
    });
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 22 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.2 }}
      transition={{ duration: 0.55, delay: index * 0.1, ease: MOTION_EASE }}
      className="relative pl-10 sm:pl-14"
    >
      {/* Glowing Vertical Timeline Node */}
      <span
        aria-hidden="true"
        className={`absolute left-[11px] sm:left-[15px] top-8 w-4 h-4 rounded-full border-2 border-[#08030F] z-20 ${
          isInfoCroft
            ? 'bg-[#EF00FF] shadow-[0_0_16px_#EF00FF]'
            : 'bg-[#FFD447] shadow-[0_0_16px_#FFD447]'
        }`}
      />

      <div
        ref={cardRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        style={{
          ...tiltStyle,
          transformStyle: 'preserve-3d',
          willChange: 'transform',
        }}
        className={`cyber-card ${
          !isInfoCroft ? 'cyber-card-gold' : ''
        } rounded-2xl p-7 sm:p-8 flex flex-col justify-between relative shadow-xl group overflow-hidden`}
      >
        <div
          className="pointer-events-none absolute inset-0 rounded-2xl transition-opacity duration-300"
          style={{
            opacity: mousePos.isHovered ? 1 : 0,
            background: `radial-gradient(380px circle at ${mousePos.x}px ${mousePos.y}px, ${
              isInfoCroft ? 'rgba(239, 0, 255, 0.13)' : 'rgba(255, 212, 71, 0.13)'
            }, transparent 70%)`,
          }}
        />

        <span className="cyber-corner cyber-corner-tl" />
        <span className="cyber-corner cyber-corner-tr" />
        <span className="cyber-corner cyber-corner-bl" />
        <span className="cyber-corner cyber-corner-br" />

        <div className="space-y-4 relative z-10">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span
              className={`px-3 py-1 rounded-full text-xs font-mono font-semibold border ${
                exp.badgeColor || 'border-[#9747FF]/40 text-[#E9D5FF] bg-[#240A38]/75'
              }`}
            >
              <span className="inline-block w-1.5 h-1.5 rounded-full bg-[#EF00FF] animate-pulse mr-1.5" />
              {exp.type} • {exp.period}
            </span>
            {exp.credentialId && (
              <span className="text-xs font-mono text-[#BDB4CA] bg-[#08030F]/65 px-2.5 py-1 rounded border border-[#9747FF]/30 flex items-center gap-1.5">
                <span className="text-[#BDB4CA]/60">ID:</span>
                <span className="text-[#FFD447] font-semibold">{exp.credentialId}</span>
              </span>
            )}
          </div>

          <div className="space-y-1.5">
            <h3 className="font-display text-xl sm:text-[23px] font-bold tracking-[-0.015em] text-[#F8F7FC] group-hover:text-[#FFD447] transition-colors leading-snug">
              {exp.role}
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-[15px] pt-0.5">
              <span className="text-[#E066FF] font-semibold">{exp.company}</span>
              <span className="text-white/30">•</span>
              <span className="text-[#BDB4CA] text-[13px] font-mono">{exp.domain}</span>
              {isInfoCroft && (
                <span className="inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded bg-[#240A38] border border-[#FFD447]/40 text-[#FFD447] font-semibold">
                  ✓ MSME Recognized
                </span>
              )}
            </div>
            {exp.dates && (
              <p className="text-[13px] text-[#BDB4CA]/80 font-mono pt-1">
                {exp.dates} {exp.location && `| ${exp.location}`}
              </p>
            )}
          </div>

          <p className="text-[14.5px] sm:text-[15px] text-[#BDB4CA] font-normal leading-relaxed">
            {exp.description}
          </p>

          <div className="space-y-2.5 pt-2">
            <h4 className="text-xs font-mono uppercase tracking-[0.14em] text-[#B975FF] font-semibold">
              Key Deliverables &amp; Practical Execution
            </h4>
            <ul className="space-y-1.5">
              {exp.responsibilities.map((resp: string, idx: number) => (
                <li
                  key={idx}
                  className="group/item text-sm text-[#BDB4CA] flex items-start gap-2.5 font-normal leading-relaxed p-1.5 -mx-1.5 rounded-lg hover:bg-white/[0.04] transition-all duration-200"
                >
                  <span className="text-[#EF00FF] mt-0.5 shrink-0 transition-transform duration-200 group-hover/item:translate-x-1">
                    ▹
                  </span>
                  <span className="group-hover/item:text-[#F8F7FC] transition-colors">{resp}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="flex flex-wrap gap-2 pt-2">
            {exp.skills.map((skill: string) => (
              <span
                key={skill}
                className="text-xs font-mono px-2.5 py-1 rounded-lg bg-[#240A38]/75 border border-[#9747FF]/35 text-[#E9D5FF] hover:border-[#EF00FF]/70 hover:text-[#F8F7FC] transition-all duration-200 cursor-default"
              >
                {skill}
              </span>
            ))}
          </div>
        </div>

        <div className="pt-5 mt-6 border-t border-white/10 flex flex-wrap items-center justify-between gap-3 relative z-10">
          {isInfoCroft ? (
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onOpenCertModal('/Certi/Info_Croft_Cyber_Security_Internship_Certificate.png')}
                className="btn-light-shine inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] text-[13px] font-semibold transition-all duration-200 cursor-pointer shadow-[0_0_16px_rgba(239,0,255,0.28)]"
              >
                <span>View Certificate</span>
              </button>
              <a
                href="/Certi/Info_Croft_Cyber_Security_Internship_Certificate.pdf"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-[13px] text-[#FFD447] hover:text-[#F8F7FC] font-mono transition-colors"
              >
                <span>Download PDF ↗</span>
              </a>
            </div>
          ) : (
            <a
              href={exp.certificateUrl || '#'}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#240A38] border border-[#FFD447]/45 hover:bg-[#FFD447] text-[#FFD447] hover:text-[#08030F] text-[13px] font-semibold transition-all duration-200 cursor-pointer"
            >
              <span>View Credential</span>
              <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M14 5l7 7m0 0l-7 7m7-7H3" />
              </svg>
            </a>
          )}

          <span className="text-[11px] font-mono px-2.5 py-1 rounded bg-[#08030F]/70 text-[#FFD447] border border-[#FFD447]/35 flex items-center gap-1.5">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#FFD447] opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[#FFD447]" />
            </span>
            VERIFIED CREDENTIAL
          </span>
        </div>
      </div>
    </motion.div>
  );
}

export default function Experience() {
  const experiences = personalData.experiences || [];
  const [selectedCertModal, setSelectedCertModal] = useState<string | null>(null);
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const { scrollYProgress } = useScroll({
    target: timelineRef,
    offset: ['start 82%', 'end 65%'],
  });
  const lineScaleY = useTransform(scrollYProgress, [0, 1], [0, 1]);

  return (
    <section
      id="experience"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/60 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20 relative overflow-hidden`}
    >
      <div className={`${LAYOUT_TOKENS.containerClass} relative z-10`}>
        <SectionHeading
          eyebrow="Field & Industry Exposure"
          eyebrowIcon={<span className="w-2 h-2 rounded-full bg-[#EF00FF] animate-pulse" />}
          title="Work Experience & Internships"
          subtitle="Practical industry track records, verified cybersecurity internship roles, and hands-on production engineering."
          className="mb-16"
        />

        {/* Scroll-Drawn Vertical Neon-Purple Timeline */}
        <div className="max-w-5xl mx-auto">
          <div ref={timelineRef} className="relative space-y-10 mb-16">
            <div
              aria-hidden="true"
              className="absolute left-[18px] sm:left-[22px] top-4 bottom-4 w-[2px] bg-[#9747FF]/20 rounded-full"
            />
            <motion.div
              aria-hidden="true"
              style={{ scaleY: lineScaleY, transformOrigin: 'top' }}
              className="absolute left-[18px] sm:left-[22px] top-4 bottom-4 w-[2px] bg-gradient-to-b from-[#EF00FF] via-[#9747FF] to-[#FFD447] shadow-[0_0_12px_rgba(239,0,255,0.55)] rounded-full"
            />

            {experiences.map((exp: ExperienceType, idx: number) => (
              <ExperienceCard
                key={exp.id}
                exp={exp}
                index={idx}
                onOpenCertModal={(imgUrl) => setSelectedCertModal(imgUrl)}
              />
            ))}
          </div>

          {/* Info Croft Spotlight Banner */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.25 }}
            transition={{ duration: 0.6, ease: MOTION_EASE }}
            className="cyber-card rounded-2xl p-6 sm:p-8 flex flex-col md:flex-row items-center gap-6 justify-between relative group"
          >
            <span className="cyber-corner cyber-corner-tl" />
            <span className="cyber-corner cyber-corner-br" />

            <div className="space-y-2 text-center md:text-left relative z-10">
              <div className="flex flex-wrap items-center justify-center md:justify-start gap-2">
                <span className="px-2.5 py-0.5 rounded text-xs font-mono font-bold bg-[#EF00FF]/15 text-[#E9D5FF] border border-[#EF00FF]/45 flex items-center gap-1.5">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#EF00FF] animate-ping" />
                  OFFICIAL INTERNSHIP VERIFICATION
                </span>
                <span className="text-xs text-[#FFD447] font-mono bg-[#08030F]/60 px-2.5 py-0.5 rounded border border-[#FFD447]/30">
                  Credential ID: DS25-008
                </span>
              </div>
              <h3 className="font-display text-xl sm:text-2xl font-bold tracking-[-0.015em] text-[#F8F7FC] group-hover:text-[#FFD447] transition-colors">
                Cyber Security Internship Program at INFO CROFT
              </h3>
              <p className="text-sm text-[#BDB4CA] max-w-2xl font-normal leading-relaxed">
                Successfully executed real-time security assessments and learned defense-in-depth methodologies under recognized MSME accreditation with distinction.
              </p>
            </div>

            <div className="flex items-center gap-3 shrink-0 relative z-10">
              <button
                type="button"
                onClick={() => setSelectedCertModal('/Certi/Info_Croft_Cyber_Security_Internship_Certificate.png')}
                className="btn-light-shine px-5 py-2.5 rounded-xl bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] font-semibold text-[13px] transition-all duration-200 shadow-[0_0_20px_rgba(239,0,255,0.32)] cursor-pointer"
              >
                View Certificate
              </button>
              <a
                href="/Certi/Info_Croft_Cyber_Security_Internship_Certificate.pdf"
                target="_blank"
                rel="noopener noreferrer"
                className="px-4 py-2.5 rounded-xl border border-[#FFD447]/50 hover:border-[#FFD447] text-[#FFD447] hover:text-[#F8F7FC] font-semibold text-[13px] transition-all duration-200"
              >
                PDF ↗
              </a>
            </div>
          </motion.div>
        </div>
      </div>

      {/* Certificate Modal Lightbox */}
      {selectedCertModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#08030F]/90 backdrop-blur-md"
          onClick={() => setSelectedCertModal(null)}
        >
          <div
            className="relative max-w-2xl w-full bg-[#15071F] border border-[#EF00FF]/45 rounded-2xl p-4 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between pb-3 border-b border-white/10 mb-3">
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-[#EF00FF] animate-pulse" />
                <h4 className="text-sm font-bold text-[#F8F7FC] font-mono">
                  INFO CROFT • Certificate of Completion (DS25-008)
                </h4>
              </div>
              <button
                type="button"
                onClick={() => setSelectedCertModal(null)}
                aria-label="Close certificate preview"
                className="w-8 h-8 rounded-full bg-white/10 hover:bg-white/20 flex items-center justify-center text-gray-300 hover:text-white transition-colors cursor-pointer"
              >
                ✕
              </button>
            </div>
            <div className="relative rounded-xl overflow-hidden border border-white/10 bg-black/60 max-h-[75vh] flex items-center justify-center">
              <img
                src={selectedCertModal}
                alt="Info Croft Cyber Security Internship Certificate"
                className="max-h-[70vh] w-auto object-contain rounded-lg shadow-lg"
              />
            </div>
            <div className="flex items-center justify-between pt-3 mt-2 text-xs font-mono text-[#BDB4CA]">
              <span>Domain: Cyber Security</span>
              <a
                href="/Certi/Info_Croft_Cyber_Security_Internship_Certificate.pdf"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[#FFD447] hover:underline flex items-center gap-1 font-semibold"
              >
                <span>Open full-resolution PDF</span> ↗
              </a>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
