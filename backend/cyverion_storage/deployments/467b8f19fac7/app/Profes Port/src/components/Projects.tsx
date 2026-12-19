import React, { useState } from 'react';
import { FolderGit2 } from 'lucide-react';
import { personalData, type Project } from '../data/portfolio';
import { LAYOUT_TOKENS } from '../styles/theme';
import SectionHeading from './SectionHeading';
import ProjectCard from './ProjectCard';
import ProjectModal from './ProjectModal';

const FILTER_CATEGORIES: Project['filterCategory'][] = [
  'All',
  'VAPT & Offensive',
  'AI & Threat Intel',
  'Defense & Systems',
];

export default function Projects() {
  const [selectedCategory, setSelectedCategory] =
    useState<Project['filterCategory']>('All');
  const [activeProject, setActiveProject] = useState<Project | null>(null);

  const filteredProjects =
    selectedCategory === 'All'
      ? personalData.projects
      : personalData.projects.filter((p) => p.filterCategory === selectedCategory);

  return (
    <section
      id="projects"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/55 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20 overflow-hidden`}
    >
      <div className={LAYOUT_TOKENS.containerClass}>
        <SectionHeading
          eyebrow="Security Lab & Engineering"
          eyebrowIcon={<FolderGit2 className="w-4 h-4 text-[#FFD447]" />}
          title="Projects & Security Systems"
          subtitle="In-depth security platforms, AI anomaly engines, automation utilities, and defensive systems. Click any card to inspect its architecture."
          className="mb-12"
        />

        {/* Category Filter Tabs */}
        <div className="flex flex-wrap justify-center gap-2.5 mb-12">
          {FILTER_CATEGORIES.map((category) => {
            const active = selectedCategory === category;
            return (
              <button
                key={category}
                type="button"
                onClick={() => setSelectedCategory(category)}
                className={`relative px-4 py-2 rounded-full text-[13px] font-semibold border transition-all duration-200 cursor-pointer ${
                  active
                    ? 'bg-gradient-to-r from-[#9747FF] to-[#EF00FF] border-[#EF00FF] text-[#F8F7FC] shadow-[0_0_20px_rgba(239,0,255,0.35)]'
                    : 'bg-[#15071F]/85 border-[#9747FF]/30 text-[#BDB4CA] hover:text-[#F8F7FC] hover:border-[#EF00FF]/60'
                }`}
              >
                {category}
              </button>
            );
          })}
        </div>

        {/* Responsive 3-Column Project Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {filteredProjects.map((project, idx) => (
            <ProjectCard
              key={project.id}
              project={project}
              index={idx}
              onSelect={setActiveProject}
              variant="detailed"
            />
          ))}
        </div>
      </div>

      <ProjectModal project={activeProject} onClose={() => setActiveProject(null)} />
    </section>
  );
}
