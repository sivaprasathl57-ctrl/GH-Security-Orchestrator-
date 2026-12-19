import React, { useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { X, ExternalLink, Github, ShieldCheck, Layers, Cpu } from 'lucide-react';
import type { Project } from '../data/portfolio';
import { MOTION_EASE } from '../styles/theme';

interface ProjectModalProps {
  project: Project | null;
  onClose: () => void;
}

export default function ProjectModal({ project, onClose }: ProjectModalProps) {
  useEffect(() => {
    if (!project) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [project, onClose]);

  return (
    <AnimatePresence>
      {project && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
          className="fixed inset-0 z-[120] bg-[#040108]/85 backdrop-blur-md flex items-center justify-center p-4 sm:p-6 overflow-y-auto"
          role="dialog"
          aria-modal="true"
          aria-labelledby="project-modal-title"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 18 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 14 }}
            transition={{ duration: 0.25, ease: MOTION_EASE }}
            onClick={(e) => e.stopPropagation()}
            className="relative w-full max-w-3xl rounded-3xl bg-gradient-to-br from-[#15071F]/95 via-[#0E0418]/98 to-[#08030F] border border-[#9747FF]/48 shadow-[0_24px_80px_rgba(151,71,255,0.36)] p-6 sm:p-8 text-[#F8F7FC] max-h-[90vh] overflow-y-auto"
          >
            {/* Top Neon Bar */}
            <div
              className={`absolute top-0 left-0 right-0 h-[3px] rounded-t-3xl bg-gradient-to-r ${
                project.accent === 'gold'
                  ? 'from-[#FFC107] via-[#FFD447] to-[#EF00FF]'
                  : 'from-[#9747FF] via-[#EF00FF] to-[#FFD447]'
              }`}
            />

            {/* Header */}
            <div className="flex items-start justify-between gap-4 mb-6">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="px-3 py-1 rounded-full text-[11px] font-mono font-semibold bg-[#240A38] border border-[#9747FF]/45 text-[#E9D5FF]">
                    {project.category}
                  </span>
                  <span className="px-3 py-1 rounded-full text-[11px] font-mono font-semibold bg-[#FFD447]/10 border border-[#FFD447]/40 text-[#FFD447]">
                    {project.status}
                  </span>
                </div>
                <h2
                  id="project-modal-title"
                  className="font-display text-2xl sm:text-3xl font-bold text-[#F8F7FC] tracking-tight"
                >
                  {project.title}
                </h2>
                <p className="text-sm sm:text-[15px] text-[#B975FF] font-medium">
                  {project.tagline}
                </p>
              </div>

              <button
                type="button"
                onClick={onClose}
                aria-label="Close project details"
                className="p-2 rounded-xl bg-white/[0.05] border border-white/15 text-[#BDB4CA] hover:text-[#F8F7FC] hover:border-[#EF00FF] transition-colors shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Overview */}
            <div className="space-y-6">
              <p className="text-[#BDB4CA] text-[15px] leading-relaxed">
                {project.description}
              </p>

              {/* Architecture & Features */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                <div className="p-5 rounded-2xl bg-[#08030F]/75 border border-[#9747FF]/25 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-[0.14em] text-[#FFD447] font-semibold">
                    <Layers className="w-4 h-4" />
                    <span>Architecture Pipeline</span>
                  </div>
                  <ul className="space-y-2 text-[13.5px] text-[#BDB4CA]">
                    {project.architecture.map((item, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="text-[#EF00FF] mt-0.5 shrink-0">▹</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="p-5 rounded-2xl bg-[#08030F]/75 border border-[#9747FF]/25 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-[0.14em] text-[#B975FF] font-semibold">
                    <Cpu className="w-4 h-4" />
                    <span>Key Capabilities</span>
                  </div>
                  <ul className="space-y-2 text-[13.5px] text-[#BDB4CA]">
                    {project.features.map((item, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="text-[#FFD447] mt-0.5 shrink-0">✓</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Security Boundary Note */}
              {project.securityNotes && (
                <div className="p-4 rounded-2xl bg-[#240A38]/45 border border-[#9747FF]/30 flex items-start gap-3 text-sm text-[#E9D5FF]">
                  <ShieldCheck className="w-5 h-5 text-[#FFD447] shrink-0 mt-0.5" />
                  <span>{project.securityNotes}</span>
                </div>
              )}

              {/* Technologies */}
              <div className="space-y-2">
                <div className="text-xs font-mono uppercase tracking-[0.14em] text-[#BDB4CA]">
                  Tech Stack
                </div>
                <div className="flex flex-wrap gap-2">
                  {project.technologies.map((tech) => (
                    <span
                      key={tech}
                      className="px-3 py-1 rounded-full text-xs font-mono bg-[#15071F] border border-[#9747FF]/40 text-[#E9D5FF]"
                    >
                      {tech}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            {/* Footer Actions */}
            <div className="mt-7 pt-5 border-t border-white/10 flex flex-wrap items-center justify-between gap-3">
              <button
                type="button"
                onClick={onClose}
                className="px-5 py-2.5 rounded-full border border-white/15 text-[#BDB4CA] hover:text-[#F8F7FC] hover:border-[#9747FF] text-sm font-medium transition-colors"
              >
                Close Preview
              </button>

              <div className="flex flex-wrap items-center gap-3">
                {project.link && (
                  <a
                    href={project.link}
                    onClick={project.link.startsWith('#') ? onClose : undefined}
                    target={project.link.startsWith('#') ? undefined : '_blank'}
                    rel={project.link.startsWith('#') ? undefined : 'noopener noreferrer'}
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full border border-[#FFD447]/60 text-[#FFD447] hover:bg-[#FFD447] hover:text-[#08030F] font-semibold text-sm transition-all duration-200"
                  >
                    <span>Explore Advisory / Details</span>
                    <ExternalLink className="w-4 h-4" />
                  </a>
                )}
                {project.github && (
                  <a
                    href={project.github}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] font-semibold text-sm shadow-[0_0_20px_rgba(239,0,255,0.32)] hover:shadow-[0_0_28px_rgba(239,0,255,0.55)] transition-all duration-200"
                  >
                    <Github className="w-4 h-4" />
                    <span>View Repository</span>
                  </a>
                )}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
