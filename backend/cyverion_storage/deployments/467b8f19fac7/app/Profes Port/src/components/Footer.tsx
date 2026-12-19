import React from 'react';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS } from '../styles/theme';

export default function Footer() {
  return (
    <footer className="w-full bg-[#08030F]/92 backdrop-blur-md border-t border-[#9747FF]/25 py-10 text-[#BDB4CA]">
      <div className={`${LAYOUT_TOKENS.containerClass} flex flex-col sm:flex-row items-center justify-between gap-6`}>
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-full bg-[#15071F] border border-[#EF00FF]/55 p-[2px] flex items-center justify-center overflow-hidden shadow-[0_0_12px_rgba(151,71,255,0.35)]">
            <img
              src="/profile_cropped.png"
              alt={personalData.name}
              className="w-full h-full object-cover rounded-full"
            />
          </div>
          <div>
            <div className="font-display text-[#F8F7FC] font-bold text-[15px] tracking-tight">
              {personalData.name}
            </div>
            <div className="text-[12.5px] text-[#B975FF]">{personalData.role}</div>
          </div>
        </div>

        {/* Links */}
        <div className="flex flex-wrap items-center justify-center gap-5 text-[13px] font-medium text-[#BDB4CA]">
          <a href="#hero" className="hover:text-[#FFD447] transition-colors duration-200">Home</a>
          <a href="#about" className="hover:text-[#FFD447] transition-colors duration-200">About</a>
          <a href="#skills" className="hover:text-[#FFD447] transition-colors duration-200">Skills</a>
          <a href="#projects" className="hover:text-[#FFD447] transition-colors duration-200">Projects</a>
          <a href="#disclosures" className="hover:text-[#FFD447] transition-colors duration-200">Vulnerability Disclosure</a>
          <a href="#certifications" className="hover:text-[#FFD447] transition-colors duration-200">Certifications</a>
          <a href="#contact" className="hover:text-[#FFD447] transition-colors duration-200">Contact</a>
        </div>

        {/* Copyright */}
        <div className="text-[12.5px] text-[#BDB4CA]/75">
          &copy; {new Date().getFullYear()} {personalData.name}. All rights reserved.
        </div>
      </div>
    </footer>
  );
}
