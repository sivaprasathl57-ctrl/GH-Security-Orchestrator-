import React from 'react';
import { motion } from 'framer-motion';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

export default function Research() {
  return (
    <section
      id="research"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/55 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20`}
    >
      <div className={LAYOUT_TOKENS.containerClass}>
        <SectionHeading
          eyebrow="Scholarly Contributions"
          title="Publications & Security Research"
          className="mb-14"
        />

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.25 }}
          transition={{ duration: 0.6, ease: MOTION_EASE }}
          className="cyber-card cyber-card-gold max-w-4xl mx-auto p-8 lg:p-10 rounded-3xl shadow-2xl relative"
        >
          <span className="cyber-corner cyber-corner-tl" />
          <span className="cyber-corner cyber-corner-tr" />
          <span className="cyber-corner cyber-corner-bl" />
          <span className="cyber-corner cyber-corner-br" />
          <div className="flex flex-wrap items-center gap-3 mb-4">
            <span className="cyber-badge px-3 py-1 rounded-full text-xs font-mono font-semibold bg-[#240A38] border border-[#9747FF]/45 text-[#E9D5FF]">
              Peer-Reviewed Journal Publication
            </span>
            <span className="text-xs text-[#FFD447] font-mono border border-[#FFD447]/40 px-2.5 py-0.5 rounded-full bg-[#15071F]">
              IJETED CERTIFIED
            </span>
          </div>

          <h3 className="font-display text-xl sm:text-2xl font-bold tracking-[-0.015em] leading-snug text-[#F8F7FC] mb-2">
            Automated Vulnerability Assessment and Security Optimization in Emerging Computing Environments
          </h3>

          <p className="text-[#E066FF] text-[15px] font-medium mb-4">
            Published in: International Journal of Engineering Trends and Emerging Discoveries (IJETED)
          </p>

          <p className="text-[#BDB4CA] text-[15px] sm:text-base leading-[1.7] font-normal mb-6">
            Investigating dynamic vulnerability discovery models, mitigating attack surfaces in distributed web systems, and establishing automated verification strategies that bridge academic research with real-world defensive engineering.
          </p>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-6 border-t border-white/10">
            <div className="text-[13px] text-[#BDB4CA]">
              <span className="text-[#F8F7FC] font-semibold">Contributing Researchers:</span> Siva Prasath L., Dhivya K., Ram Prasath D., Sanjay D.
            </div>
            <a
              href="/Certi/IJETED_Certificate__Dhivya__K__Ram_Prasath_D__Sanjay__D___Siva_Prasath_L_1762968639 (1).pdf"
              target="_blank"
              rel="noopener noreferrer"
              className="btn-light-shine px-5 py-2.5 rounded-full bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] hover:shadow-[0_0_24px_rgba(239,0,255,0.42)] transition-all duration-250 text-[13px] font-semibold flex items-center gap-2"
            >
              <span>View Publication Certificate</span>
              <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
              </svg>
            </a>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
