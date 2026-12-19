/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        primary: {
          DEFAULT: '#9747FF', // Electric Violet
          neon: '#EF00FF',    // Neon Magenta
          soft: '#B975FF',    // Soft Violet Highlight
          deep: '#240A38',    // Deep Violet Surface
        },
        gold: {
          DEFAULT: '#FFD447', // Golden Yellow Accent
          neon: '#FFC107',    // Luminous Gold
        },
        background: '#08030F',
        surface: '#15071F',
        'text-primary': '#F8F7FC',
        'text-secondary': '#BDB4CA',
      },
      fontFamily: {
        display: ['"Space Grotesk"', 'Inter', 'system-ui', 'sans-serif'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      maxWidth: {
        portfolio: '1440px',
      },
      spacing: {
        section: '5.5rem', // 88px (8px grid)
        'section-lg': '7rem', // 112px (8px grid)
      },
      boxShadow: {
        glow: '0 0 14px var(--tw-shadow-color)',
        'neon-purple': '0 0 24px rgba(151, 71, 255, 0.42)',
        'neon-magenta': '0 0 28px rgba(239, 0, 255, 0.42)',
        'neon-gold': '0 0 22px rgba(255, 212, 71, 0.32)',
      },
    },
  },
  plugins: [],
};
