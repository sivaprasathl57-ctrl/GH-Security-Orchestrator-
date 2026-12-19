import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Download, Menu, X } from 'lucide-react';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';

interface NavLinkItem {
  id: string;
  label: string;
  href: string;
}

const NAV_LINKS: NavLinkItem[] = [
  { id: 'hero', label: 'Home', href: '#hero' },
  { id: 'about', label: 'About', href: '#about' },
  { id: 'experience', label: 'Experience', href: '#experience' },
  { id: 'skills', label: 'Skills', href: '#skills' },
  { id: 'projects', label: 'Projects', href: '#projects' },
  { id: 'disclosures', label: 'Vulnerability Disclosure', href: '#disclosures' },
  { id: 'certifications', label: 'Certifications', href: '#certifications' },
  { id: 'education', label: 'Education', href: '#education' },
  { id: 'bugbounty', label: 'Bug Bounties', href: '#bugbounty' },
  { id: 'contact', label: 'Contact', href: '#contact' },
];

export default function Navbar() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeId, setActiveId] = useState('hero');
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => {
      setScrolled(window.scrollY > 24);

      // Ensure bottom-most section highlights when scrolled to page end
      const nearBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 80;
      if (nearBottom) {
        setActiveId('contact');
      } else if (window.scrollY < 100) {
        setActiveId('hero');
      }
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const sections = NAV_LINKS.map((item) => document.getElementById(item.id)).filter(
      (el): el is HTMLElement => Boolean(el)
    );
    if (sections.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible.length > 0) {
          setActiveId(visible[0].target.id);
        }
      },
      {
        rootMargin: '-22% 0px -58% 0px',
        threshold: [0.05, 0.2, 0.45],
      }
    );

    sections.forEach((sec) => observer.observe(sec));
    return () => observer.disconnect();
  }, []);

  // Close mobile drawer on Escape key
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  return (
    <motion.header
      initial={{ opacity: 0, y: -18 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6, ease: MOTION_EASE }}
      className={`fixed top-0 left-0 w-full z-50 transition-all duration-250 ${
        scrolled
          ? 'bg-[#08030F]/88 backdrop-blur-xl border-b border-[#9747FF]/28 shadow-[0_8px_32px_rgba(8,3,15,0.78)]'
          : 'bg-[#08030F]/62 backdrop-blur-md border-b border-white/[0.06]'
      }`}
    >
      <div className={`${LAYOUT_TOKENS.containerClass} h-[76px] flex items-center justify-between gap-4`}>
        {/* Left: Circular Portrait Avatar + Name */}
        <a
          href="#hero"
          onClick={() => setActiveId('hero')}
          className="flex items-center gap-3 text-[#F8F7FC] font-display font-semibold text-[15px] tracking-[-0.015em] group shrink-0"
        >
          <div className="relative w-9 h-9 rounded-full bg-[#15071F] border border-[#EF00FF]/60 p-[2px] flex items-center justify-center shadow-[0_0_14px_rgba(151,71,255,0.4)] group-hover:border-[#FFD447] group-hover:shadow-[0_0_18px_rgba(255,212,71,0.4)] transition-all duration-250 overflow-hidden">
            <img
              src="/profile_cropped.png"
              alt={personalData.name}
              className="w-full h-full object-cover rounded-full"
            />
          </div>
          <span className="font-display font-semibold text-[#F8F7FC] group-hover:text-[#FFD447] transition-colors duration-200 whitespace-nowrap">
            {personalData.name}
          </span>
        </a>

        {/* Center: Translucent Nav Links with Animated Magenta Active Underline */}
        <nav
          aria-label="Primary navigation"
          className="hidden xl:flex items-center gap-4 2xl:gap-5 text-[13px] font-medium text-[#BDB4CA]"
        >
          {NAV_LINKS.map((item) => {
            const isActive = activeId === item.id;
            return (
              <a
                key={item.id}
                href={item.href}
                onClick={() => setActiveId(item.id)}
                aria-current={isActive ? 'location' : undefined}
                className={`relative py-2 whitespace-nowrap transition-colors duration-200 ${
                  isActive
                    ? 'text-[#F8F7FC] font-semibold drop-shadow-[0_0_8px_rgba(239,0,255,0.45)]'
                    : 'hover:text-[#F8F7FC]'
                }`}
              >
                <span>{item.label}</span>
                {isActive && (
                  <motion.span
                    layoutId="navbar-active-indicator"
                    transition={{ type: 'spring', stiffness: 380, damping: 32 }}
                    className="absolute left-0 right-0 -bottom-[2px] h-[2px] rounded-full bg-gradient-to-r from-[#9747FF] via-[#EF00FF] to-[#FFD447] shadow-[0_0_12px_rgba(239,0,255,0.8)]"
                  />
                )}
              </a>
            );
          })}
        </nav>

        {/* Compact Tablet / Laptop Nav Links (lg to xl) */}
        <nav
          aria-label="Compact navigation"
          className="hidden lg:flex xl:hidden items-center gap-3 text-[12px] font-medium text-[#BDB4CA] overflow-x-auto"
        >
          {NAV_LINKS.map((item) => {
            const isActive = activeId === item.id;
            return (
              <a
                key={item.id}
                href={item.href}
                onClick={() => setActiveId(item.id)}
                aria-current={isActive ? 'location' : undefined}
                className={`relative py-2 whitespace-nowrap transition-colors duration-200 ${
                  isActive ? 'text-[#F8F7FC] font-semibold' : 'hover:text-[#F8F7FC]'
                }`}
              >
                <span>{item.label}</span>
                {isActive && (
                  <motion.span
                    layoutId="navbar-active-indicator-lg"
                    transition={{ type: 'spring', stiffness: 380, damping: 32 }}
                    className="absolute left-0 right-0 -bottom-[2px] h-[2px] rounded-full bg-gradient-to-r from-[#9747FF] via-[#EF00FF] to-[#FFD447]"
                  />
                )}
              </a>
            );
          })}
        </nav>

        {/* Right: Subtle Gold-Outlined Resume / CV Button */}
        <div className="hidden sm:flex items-center gap-3 shrink-0">
          <a
            href="/resume.pdf"
            download="Siva_Prasath_L_Resume.pdf"
            className="btn-gold-outline group inline-flex items-center gap-2 px-4 py-2 rounded-full bg-[#15071F]/80 hover:bg-[#FFD447]/12 border border-[#FFD447]/60 hover:border-[#FFD447] text-[#FFD447] hover:text-[#F8F7FC] font-semibold text-[13px] tracking-[-0.005em] shadow-[0_0_16px_rgba(255,212,71,0.14)] hover:shadow-[0_0_22px_rgba(255,212,71,0.3)] transition-all duration-250"
          >
            <Download className="w-3.5 h-3.5 transition-transform duration-200 group-hover:translate-y-0.5" />
            <span>Resume / CV</span>
          </a>
        </div>

        {/* Mobile Hamburger */}
        <div className="lg:hidden flex items-center">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            className="p-2 rounded-xl bg-[#15071F]/85 border border-[#9747FF]/35 text-[#E9D5FF] hover:text-[#F8F7FC] hover:border-[#EF00FF]/60 transition-colors duration-200"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-drawer"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Accessible Mobile Dropdown Drawer */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <motion.nav
            id="mobile-nav-drawer"
            aria-label="Mobile navigation"
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.25, ease: MOTION_EASE }}
            className="lg:hidden overflow-hidden bg-[#08030F]/95 backdrop-blur-xl border-b border-[#9747FF]/30"
          >
            <div className="px-6 py-5 space-y-2">
              {NAV_LINKS.map((item) => {
                const isActive = activeId === item.id;
                return (
                  <a
                    key={item.id}
                    href={item.href}
                    onClick={() => {
                      setActiveId(item.id);
                      setMobileMenuOpen(false);
                    }}
                    aria-current={isActive ? 'location' : undefined}
                    className={`flex items-center justify-between py-2.5 px-3 rounded-xl text-sm transition-colors duration-200 ${
                      isActive
                        ? 'bg-[#240A38]/85 text-[#F8F7FC] font-semibold border border-[#EF00FF]/45'
                        : 'text-[#BDB4CA] hover:text-[#F8F7FC] hover:bg-white/[0.04]'
                    }`}
                  >
                    <span>{item.label}</span>
                    {isActive && (
                      <span className="w-2 h-2 rounded-full bg-[#FFD447] shadow-[0_0_8px_#FFD447]" />
                    )}
                  </a>
                );
              })}

              <div className="pt-3 border-t border-white/10">
                <a
                  href="/resume.pdf"
                  download="Siva_Prasath_L_Resume.pdf"
                  className="flex items-center justify-center gap-2 w-full px-5 py-2.5 rounded-full bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] font-semibold text-sm shadow-[0_0_20px_rgba(239,0,255,0.3)]"
                >
                  <Download className="w-4 h-4" />
                  <span>Download Resume / CV</span>
                </a>
              </div>
            </div>
          </motion.nav>
        )}
      </AnimatePresence>
    </motion.header>
  );
}
