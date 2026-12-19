// Centralized design tokens for Siva Prasath L's cybersecurity portfolio.
// Uses an 8px-based spacing scale and the signature black-purple-magenta-gold palette.

export const THEME_COLORS = {
  background: '#08030F',
  surface: '#15071F',
  surfaceDeep: '#240A38',
  neonMagenta: '#EF00FF',
  electricViolet: '#9747FF',
  goldenYellow: '#FFD447',
  textPrimary: '#F8F7FC',
  textSecondary: '#BDB4CA',
} as const;

export const LAYOUT_TOKENS = {
  maxWidth: '1440px',
  containerClass: 'max-w-[1440px] mx-auto px-6 sm:px-10 lg:px-14 xl:px-16',
  sectionSpacingClass: 'py-20 lg:py-28 scroll-mt-20',
  headerHeightPx: 76,
} as const;

export const MOTION_EASE = [0.22, 1, 0.36, 1] as const;
