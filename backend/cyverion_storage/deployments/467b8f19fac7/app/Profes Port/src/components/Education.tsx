import React, { useRef, useState } from 'react';
import { motion, useScroll, useTransform } from 'framer-motion';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

interface Milestone {
  period: string;
  tag: string;
  tagColor: string;
  pinColor: string;
  pinIcon: string;
  title: string;
  institution: string;
  location: string;
  score: string;
  description: string;
  accentBorder: string;
  cornerColor: string;
  topGrad: string;
}

function EducationCard({
  item,
  isEven,
  index,
}: {
  item: Milestone;
  isEven: boolean;
  index: number;
}) {
  const cardRef = useRef<HTMLDivElement>(null);
  const [style, setStyle] = useState<React.CSSProperties>({
    transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) rotateZ(0deg)',
    transition: 'transform 0.4s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.25s ease',
  });

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const card = cardRef.current;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;

    const centerX = rect.width / 2;
    const centerY = rect.height / 2;

    const ratioX = (x - centerX) / centerX;
    const ratioY = (y - centerY) / centerY;

    const rotateX = ratioY * -4;
    const rotateY = ratioX * 4;
    const rotateZ = (isEven ? -1.2 : 1.2) + ratioX * 0.8;

    setStyle({
      transform: `perspective(1000px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) rotateZ(${rotateZ.toFixed(2)}deg) translateY(-4px)`,
      transition: 'transform 0.08s ease-out',
    });
  };

  const handleMouseLeave = () => {
    setStyle({
      transform: 'perspective(1000px) rotateX(0deg) rotateY(0deg) rotateZ(0deg) translateY(0px)',
      transition: 'transform 0.4s cubic-bezier(0.22, 1, 0.36, 1)',
    });
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, amount: 0.25 }}
      transition={{ duration: 0.55, delay: index * 0.1, ease: MOTION_EASE }}
    >
      <div
        ref={cardRef}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        style={{
          ...style,
          transformStyle: 'preserve-3d',
          willChange: 'transform',
        }}
        query = 'SELECT * FROM records WHERE id = %s'  # [CYVERION-REMEDIATED] parameterized placeholder
      >
        <span
          className={`absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r ${item.topGrad} opacity-50 group-hover/card:opacity-100 transition-opacity`}
        />

        <span className={`absolute top-2.5 left-2.5 w-2.5 h-2.5 border-t-2 border-l-2 ${item.cornerColor} rounded-tl opacity-0 group-hover/card:opacity-100 transition-opacity`} />
        <span className={`absolute top-2.5 right-2.5 w-2.5 h-2.5 border-t-2 border-r-2 ${item.cornerColor} rounded-tr opacity-0 group-hover/card:opacity-100 transition-opacity`} />
        <span className={`absolute bottom-2.5 left-2.5 w-2.5 h-2.5 border-b-2 border-l-2 ${item.cornerColor} rounded-bl opacity-0 group-hover/card:opacity-100 transition-opacity`} />
        <span className={`absolute bottom-2.5 right-2.5 w-2.5 h-2.5 border-b-2 border-r-2 ${item.cornerColor} rounded-br opacity-0 group-hover/card:opacity-100 transition-opacity`} />

        <div className="relative z-10 space-y-2">
          <span className={`inline-block px-3 py-1 rounded-full text-xs font-mono font-semibold border ${item.tagColor}`}>
            {item.period}
          </span>
          <div className="text-xs font-mono text-[#BDB4CA] uppercase tracking-[0.12em]">{item.tag}</div>
          <h3 className="font-display text-lg sm:text-xl font-bold tracking-[-0.015em] text-[#F8F7FC] group-hover/card:text-[#FFD447] transition-colors">
            {item.title}
          </h3>
          <p className="text-[#E066FF] font-medium text-[14.5px]">
            {item.institution}
          </p>
          <p className="text-[13px] text-[#FFD447] font-mono font-semibold">
            {item.score}
          </p>
          <p className="text-[13px] text-[#BDB4CA]/80">
            {item.location}
          </p>
          <p className="text-[13.5px] sm:text-sm text-[#BDB4CA] pt-1 font-normal leading-relaxed">
            {item.description}
          </p>
        </div>
      </div>
    </motion.div>
  );
}

export default function Education() {
  const { education } = personalData;
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const { scrollYProgress } = useScroll({
    target: timelineRef,
    offset: ['start 82%', 'end 65%'],
  });
  const lineScaleY = useTransform(scrollYProgress, [0, 1], [0, 1]);

  const milestones: Milestone[] = [
    {
      period: `${education.years} • CURRENT`,
      tag: 'BACHELOR OF ENGINEERING',
      tagColor: 'bg-[#240A38] border-[#EF00FF]/45 text-[#E9D5FF]',
      pinColor: 'border-[#EF00FF] shadow-[0_0_16px_rgba(239,0,255,0.45)]',
      pinIcon: '🎓',
      title: education.degree,
      institution: education.institution,
      location: education.location,
      score: 'Specializing in Cyber Security & Defensive Architecture',
      description: 'Hands-on focus on VAPT, network security analysis, exploit research, defensive cloud configurations, and DevSecOps pipelines.',
      accentBorder: 'hover:border-[#EF00FF]/70',
      cornerColor: 'border-[#EF00FF]',
      topGrad: 'from-[#9747FF] via-[#EF00FF] to-[#FFD447]',
    },
    {
      period: '2022–2024 • COMPLETED',
      tag: 'HIGHER SECONDARY CERTIFICATE (12TH / HSC)',
      tagColor: 'bg-[#240A38] border-[#FFD447]/45 text-[#FFD447]',
      pinColor: 'border-[#FFD447] shadow-[0_0_16px_rgba(255,212,71,0.42)]',
      pinIcon: '🏫',
      title: 'Higher Secondary School Certificate (HSC)',
      institution: education.hsc.school,
      location: education.hsc.location,
      score: `Aggregate Score: ${education.hsc.aggregate} (${education.hsc.year})`,
      description: 'Core focus in Mathematics, Physics, and Computer Science, establishing strong analytical foundations for software engineering and algorithms.',
      accentBorder: 'hover:border-[#FFD447]/70',
      cornerColor: 'border-[#FFD447]',
      topGrad: 'from-[#FFC107] via-[#FFD447] to-[#EF00FF]',
    },
    {
      period: '2021–2022 • COMPLETED',
      tag: 'SECONDARY SCHOOL CERTIFICATE (10TH / SSLC)',
      tagColor: 'bg-[#240A38] border-[#B975FF]/45 text-[#E9D5FF]',
      pinColor: 'border-[#9747FF] shadow-[0_0_16px_rgba(151,71,255,0.42)]',
      pinIcon: '📜',
      title: 'Secondary School Leaving Certificate (SSLC)',
      institution: education.sslc.school,
      location: education.sslc.location,
      score: `Score: ${education.sslc.aggregate} (${education.sslc.year})`,
      description: 'Secondary school education completed with distinction in sciences and mathematics in Manapparai, Tiruchirappalli.',
      accentBorder: 'hover:border-[#9747FF]/70',
      cornerColor: 'border-[#9747FF]',
      topGrad: 'from-[#9747FF] via-[#B975FF] to-[#EF00FF]',
    },
  ];

  return (
    <section
      id="education"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/60 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20 relative overflow-hidden`}
    >
      <div
        className="absolute inset-0 pointer-events-none opacity-20 z-0"
        style={{
          backgroundImage: 'radial-gradient(rgba(151, 71, 255, 0.25) 1.2px, transparent 1.2px)',
          backgroundSize: '26px 26px',
        }}
      />

      <div className={`${LAYOUT_TOKENS.containerClass} relative z-10`}>
        <SectionHeading
          eyebrow="Academic Foundations"
          title="Education"
          subtitle="Structured educational milestones spanning foundational schooling through advanced cybersecurity engineering."
          className="mb-16"
        />

        {/* Scroll-Drawn Timeline */}
        <div ref={timelineRef} className="max-w-4xl mx-auto relative">
          <div
            aria-hidden="true"
            className="absolute top-0 bottom-0 left-8 md:left-1/2 w-0.5 -translate-x-1/2 bg-[#9747FF]/20 rounded-full"
          />
          <motion.div
            aria-hidden="true"
            style={{ scaleY: lineScaleY, transformOrigin: 'top' }}
            className="absolute top-0 bottom-0 left-8 md:left-1/2 w-0.5 -translate-x-1/2 bg-gradient-to-b from-[#EF00FF] via-[#9747FF] to-[#FFD447] rounded-full shadow-[0_0_10px_rgba(239,0,255,0.5)]"
          />

          <div className="space-y-12">
            {milestones.map((item, idx) => {
              const isEven = idx % 2 === 0;
              return (
                <div key={item.tag} className="relative flex flex-col md:flex-row items-center gap-6 md:gap-8 group">
                  {isEven ? (
                    <div className="w-full md:w-1/2 order-2 md:order-1 md:text-right pl-16 md:pl-0">
                      <EducationCard item={item} isEven={true} index={idx} />
                    </div>
                  ) : (
                    <div className="hidden md:block md:w-1/2 md:order-1" />
                  )}

                  <div className={`absolute left-8 md:relative md:left-auto z-10 w-12 h-12 -translate-x-1/2 md:translate-x-0 rounded-full bg-[#08030F] border-2 flex items-center justify-center text-lg shadow-lg order-1 md:order-2 shrink-0 group-hover:scale-110 transition-transform duration-250 ${item.pinColor}`}>
                    {item.pinIcon}
                  </div>

                  {!isEven ? (
                    <div className="w-full md:w-1/2 order-2 md:order-3 pl-16 md:pl-0">
                      <EducationCard item={item} isEven={false} index={idx} />
                    </div>
                  ) : (
                    <div className="hidden md:block md:w-1/2 md:order-3" />
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
