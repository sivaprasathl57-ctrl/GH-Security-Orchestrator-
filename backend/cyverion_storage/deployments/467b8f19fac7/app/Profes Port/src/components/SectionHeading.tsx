import React from 'react';
import { motion } from 'framer-motion';
import { MOTION_EASE } from '../styles/theme';

interface SectionHeadingProps {
  eyebrow: string;
  eyebrowIcon?: React.ReactNode;
  title: string;
  subtitle?: string;
  align?: 'center' | 'left';
  className?: string;
}

export default function SectionHeading({
  eyebrow,
  eyebrowIcon,
  title,
  subtitle,
  align = 'center',
  className = 'mb-14',
}: SectionHeadingProps) {
  const isCentered = align === 'center';

  return (
    <motion.div
      initial={{ opacity: 0, y: 18, filter: 'blur(6px)' }}
      whileInView={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
      viewport={{ once: true, amount: 0.3 }}
      transition={{ duration: 0.65, ease: MOTION_EASE }}
      className={`${isCentered ? 'text-center max-w-3xl mx-auto' : 'text-left max-w-3xl'} space-y-3 ${className}`}
    >
      <span
        className={`font-mono text-[#EF00FF] font-semibold text-xs sm:text-[13px] tracking-[0.18em] uppercase inline-flex items-center gap-2 ${
          isCentered ? 'justify-center' : ''
        }`}
      >
        {eyebrowIcon}
        <span>{eyebrow}</span>
      </span>
      <h2 className="font-display text-3xl sm:text-4xl lg:text-[42px] font-bold tracking-[-0.025em] leading-[1.15] text-[#F8F7FC]">
        {title}
      </h2>
      <div
        className={`w-20 h-1 bg-gradient-to-r from-[#9747FF] via-[#EF00FF] to-[#FFD447] rounded-full ${
          isCentered ? 'mx-auto' : ''
        }`}
      />
      {subtitle && (
        <p className="text-[#BDB4CA] text-[15px] sm:text-base font-normal leading-relaxed pt-2">
          {subtitle}
        </p>
      )}
    </motion.div>
  );
}
