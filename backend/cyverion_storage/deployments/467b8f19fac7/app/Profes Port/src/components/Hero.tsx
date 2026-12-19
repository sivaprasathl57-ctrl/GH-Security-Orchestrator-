import React, { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { ArrowRight, Code2, Download, Shield } from 'lucide-react';
import { personalData, type Project } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import HeroPortraitShield from './HeroPortraitShield';
import AchievementStats from './AchievementStats';
import ProjectCard from './ProjectCard';
import ProjectModal from './ProjectModal';

const HERO_ROLES = personalData.positions;

export default function Hero() {
  const [roleIndex, setRoleIndex] = useState(0);
  const [displayedRoleText, setDisplayedRoleText] = useState('');
  const [isDeleting, setIsDeleting] = useState(false);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);

  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const activeRoleText = prefersReducedMotion ? HERO_ROLES[0] : displayedRoleText;

  const featuredProjects = personalData.projects.filter((p) => p.featured);

  // Smooth typewriter animation cycling through the 5 core cybersecurity roles
  useEffect(() => {
    if (prefersReducedMotion) return;

    const currentFullRole = HERO_ROLES[roleIndex];
    let delay = 68;

    if (!isDeleting && displayedRoleText === currentFullRole) {
      delay = 2200;
    } else if (isDeleting && displayedRoleText !== '') {
      delay = 34;
    } else if (isDeleting && displayedRoleText === '') {
      delay = 180;
    }

    const timer = setTimeout(() => {
      if (!isDeleting && displayedRoleText !== currentFullRole) {
        setDisplayedRoleText(currentFullRole.slice(0, displayedRoleText.length + 1));
      } else if (!isDeleting && displayedRoleText === currentFullRole) {
        setIsDeleting(true);
      } else if (isDeleting && displayedRoleText !== '') {
        setDisplayedRoleText(currentFullRole.slice(0, displayedRoleText.length - 1));
      } else {
        setIsDeleting(false);
        setRoleIndex((prev) => (prev + 1) % HERO_ROLES.length);
      }
    }, delay);

    return () => clearTimeout(timer);
  }, [displayedRoleText, isDeleting, roleIndex, prefersReducedMotion]);

  const containerVariants = {
    hidden: { opacity: 0 },
    visible: {
      opacity: 1,
      transition: {
        staggerChildren: 0.11,
        delayChildren: 0.08,
      },
    },
  };

  const itemVariants = {
    hidden: { opacity: 0, y: 18 },
    visible: {
      opacity: 1,
      y: 0,
      transition: { duration: 0.65, ease: MOTION_EASE },
    },
  };

  return (
    <section
      id="hero"
      className="relative min-h-screen pt-28 pb-20 lg:pt-32 lg:pb-24 bg-transparent text-[#F8F7FC] flex flex-col justify-center overflow-hidden"
    >
      {/* Subtle Readability Scrim Preventing Left Globe Overlap with Hero Copy */}
      <div
        aria-hidden="true"
        className="absolute inset-0 bg-[radial-gradient(ellipse_54%_58%_at_22%_42%,rgba(8,3,15,0.68)_0%,transparent_74%)] pointer-events-none z-0"
      />

      <div className={`${LAYOUT_TOKENS.containerClass} w-full relative z-10 space-y-12`}>
        {/* TOP TWO-COLUMN HERO */}
        <motion.div
          variants={containerVariants}
          initial="hidden"
          animate="visible"
          className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-8 items-center"
        >
          {/* LEFT COLUMN: Introductory Copy, Typewriter Roles, Socials, CTAs */}
          <div className="lg:col-span-6 space-y-6">
            <motion.div variants={itemVariants}>
              <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full bg-[#15071F]/85 border border-[#9747FF]/50 text-[11px] font-mono uppercase tracking-[0.2em] text-[#E9D5FF] shadow-[0_0_20px_rgba(151,71,255,0.24)] backdrop-blur-md">
                <Shield className="w-3.5 h-3.5 text-[#FFD447] fill-[#FFD447]/20" />
                <span>Cybersecurity Portfolio</span>
              </div>
            </motion.div>

            <motion.div variants={itemVariants}>
              <h1 className="text-4xl sm:text-5xl xl:text-[56px] font-display font-bold tracking-[-0.03em] leading-[1.06]">
                <span className="hero-name-shine">Siva Prasath </span>
                <span className="text-[#FFD447] drop-shadow-[0_0_20px_rgba(255,212,71,0.6)]">
                  L
                </span>
              </h1>
            </motion.div>

            <motion.div variants={itemVariants} className="space-y-3">
              <div className="h-[36px] sm:h-[40px] flex items-center text-xl sm:text-2xl lg:text-[25px] font-display font-semibold tracking-[-0.015em] leading-[1.3]">
                <span className="text-[#E066FF]">{activeRoleText}</span>
                <span
                  aria-hidden="true"
                  className="inline-block w-[2.5px] h-6 bg-[#FFD447] ml-1.5 animate-pulse rounded-full shadow-[0_0_10px_#FFD447]"
                />
              </div>
              <div className="h-[2.5px] w-28 bg-gradient-to-r from-[#FFD447] via-[#EF00FF] to-transparent rounded-full" />
            </motion.div>

            <motion.p
              variants={itemVariants}
              className="text-[#BDB4CA] text-[15px] sm:text-base leading-[1.7] max-w-xl font-normal"
            >
              Cybersecurity Scholar specializing in{' '}
              <span className="text-[#F8F7FC] font-semibold">B.E. CSE (Cyber Security)</span>{' '}
              at Sri Shakthi Institute. Focused on{' '}
              <span className="text-[#E066FF] font-semibold">VAPT</span>,{' '}
              <span className="text-[#FFD447] font-semibold">Red Teaming</span>, AI-driven
              security automation, DevSecOps pipelines, and defending systems from complex
              real-world attack vectors.
            </motion.p>

            <motion.div variants={itemVariants} className="pt-1 flex items-center flex-wrap gap-3.5">
              <span className="text-[11px] font-mono uppercase tracking-[0.2em] font-semibold text-[#BDB4CA]/85 pr-3 border-r border-white/15">
                Connect
              </span>
              <div className="flex items-center gap-2.5">
                {[
                  {
                    href: 'https://medium.com',
                    title: 'Medium Write-ups',
                    className:
                      'w-8 h-8 rounded-lg bg-[#15071F]/90 border border-[#9747FF]/35 hover:border-[#EF00FF] text-[#F8F7FC] font-serif font-bold text-sm hover:shadow-[0_0_14px_rgba(239,0,255,0.45)]',
                    content: 'M',
                  },
                  {
                    href: 'https://twitter.com',
                    title: 'X / Twitter',
                    className:
                      'w-8 h-8 rounded-lg bg-[#15071F]/90 border border-[#9747FF]/35 hover:border-[#EF00FF] text-[#F8F7FC] font-bold text-xs hover:shadow-[0_0_14px_rgba(239,0,255,0.45)]',
                    content: '𝕏',
                  },
                  {
                    href: 'https://instagram.com',
                    title: 'Instagram',
                    className:
                      'w-8 h-8 rounded-lg bg-gradient-to-tr from-[#FFD447] via-[#EF00FF] to-[#9747FF] text-white hover:shadow-[0_0_14px_rgba(239,0,255,0.45)]',
                    content: (
                      <svg className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                        <path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zm0-2.163c-3.259 0-3.667.014-4.947.072-4.358.2-6.78 2.618-6.98 6.98-.059 1.281-.073 1.689-.073 4.948 0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98 1.281.058 1.689.072 4.948.072 3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98-1.281-.059-1.69-.073-4.949-.073zm0 5.838c-3.403 0-6.162 2.759-6.162 6.162s2.759 6.163 6.162 6.163 6.162-2.759 6.162-6.163c0-3.403-2.759-6.162-6.162-6.162zm0 10.162c-2.209 0-4-1.79-4-4 0-2.209 1.791-4 4-4s4 1.791 4 4c0 2.21-1.791 4-4 4zm6.406-11.845c-.796 0-1.441.645-1.441 1.44s.645 1.44 1.441 1.44c.795 0 1.439-.645 1.439-1.44s-.644-1.44-1.439-1.44z" />
                      </svg>
                    ),
                  },
                  {
                    href: 'https://www.linkedin.com/in/siva-prasath-l-b80843344',
                    title: 'LinkedIn Profile',
                    className:
                      'w-8 h-8 rounded-lg bg-[#0077b5] text-white text-xs font-bold hover:shadow-[0_0_14px_rgba(0,119,181,0.55)]',
                    content: 'in',
                  },
                  {
                    href: 'https://github.com/sivaprasathl57-ctrl',
                    title: 'GitHub',
                    className:
                      'w-8 h-8 rounded-lg bg-[#15071F] border border-white/20 text-[#F8F7FC] hover:border-[#FFD447] hover:shadow-[0_0_14px_rgba(255,212,71,0.35)]',
                    content: (
                      <svg className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                        <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z" />
                      </svg>
                    ),
                  },
                  {
                    href: 'https://tryhackme.com/p/lsivaprasath25',
                    title: 'TryHackMe Profile',
                    className:
                      'w-9 h-8 rounded-lg bg-[#991b1b] border border-red-500/40 text-white text-[10px] font-bold hover:shadow-[0_0_14px_rgba(220,38,38,0.5)]',
                    content: 'THM',
                  },
                ].map((item, idx) => (
                  <motion.a
                    key={item.title}
                    href={item.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    title={item.title}
                    aria-label={item.title}
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.4, delay: 0.45 + idx * 0.05, ease: MOTION_EASE }}
                    className={`${item.className} flex items-center justify-center transition-all duration-200 hover:-translate-y-0.5`}
                  >
                    {item.content}
                  </motion.a>
                ))}
              </div>
            </motion.div>

            <motion.div variants={itemVariants} className="pt-2 flex flex-wrap items-center gap-4">
              <a
                href="#projects"
                className="btn-light-shine group inline-flex items-center gap-2.5 px-7 py-3.5 rounded-full bg-gradient-to-r from-[#9747FF] via-[#EF00FF] to-[#9747FF] animate-gradient-x text-[#F8F7FC] font-semibold text-[15px] tracking-[-0.01em] shadow-[0_8px_28px_rgba(239,0,255,0.36)] hover:shadow-[0_12px_34px_rgba(239,0,255,0.52)] hover:-translate-y-0.5 transition-all duration-250"
              >
                <span>Roadmaps &amp; Projects</span>
                <ArrowRight className="w-4 h-4 transition-transform duration-250 group-hover:translate-x-1" />
              </a>

              <a
                href="/resume.pdf"
                download="Siva_Prasath_L_Resume.pdf"
                className="btn-gold-outline group inline-flex items-center gap-2.5 px-7 py-3.5 rounded-full bg-[#08030F]/65 hover:bg-[#FFD447]/10 border border-[#FFD447]/65 hover:border-[#FFD447] text-[#FFD447] hover:text-[#F8F7FC] font-semibold text-[15px] tracking-[-0.01em] shadow-[0_0_18px_rgba(255,212,71,0.14)] hover:shadow-[0_0_26px_rgba(255,212,71,0.32)] hover:-translate-y-0.5 transition-all duration-250"
              >
                <Download className="w-4 h-4 transition-transform duration-250 group-hover:translate-y-0.5" />
                <span>Download CV</span>
              </a>
            </motion.div>
          </div>

          {/* RIGHT COLUMN: Portrait Shield & Anchored Cybersecurity Tool Badges */}
          <HeroPortraitShield name={personalData.name} />
        </motion.div>

        {/* ACHIEVEMENT STATISTICS PANEL */}
        <AchievementStats />

        {/* FEATURED PROJECTS STRIP (3-Column Shared Grid) */}
        <div className="space-y-5 pt-2">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <Code2 className="w-5 h-5 text-[#EF00FF]" />
              <h2 className="font-display text-lg sm:text-xl font-bold text-[#F8F7FC] tracking-tight">
                Featured Projects
              </h2>
            </div>

            <a
              href="#projects"
              className="group inline-flex items-center gap-1.5 text-xs sm:text-[13px] font-semibold text-[#FFD447] hover:text-[#F8F7FC] border-b border-[#FFD447]/45 hover:border-[#F8F7FC] pb-0.5 transition-colors duration-200"
            >
              <span>View All Projects</span>
              <ArrowRight className="w-3.5 h-3.5 transition-transform duration-200 group-hover:translate-x-1" />
            </a>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {featuredProjects.map((project, idx) => (
              <ProjectCard
                key={project.id}
                project={project}
                index={idx}
                onSelect={setSelectedProject}
                variant="compact"
              />
            ))}
          </div>
        </div>
      </div>

      {/* Interactive Project Detail Modal */}
      <ProjectModal
        project={selectedProject}
        onClose={() => setSelectedProject(null)}
      />
    </section>
  );
}
