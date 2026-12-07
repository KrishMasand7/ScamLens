/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050814',
          900: '#090E1F',
          850: '#0D1428',
          800: '#111A33',
          700: '#192544',
          600: '#243359',
        },
        accent: {
          blue: '#3B82F6',
          'blue-glow': '#60A5FA',
          violet: '#8B5CF6',
          'violet-glow': '#A78BFA',
          cyan: '#06B6D4',
        },
        risk: {
          high: '#EF4444',
          'high-soft': '#F87171',
          medium: '#F59E0B',
          'medium-soft': '#FBBF24',
          low: '#10B981',
          'low-soft': '#34D399',
        },
        border: {
          subtle: 'rgba(148, 163, 184, 0.12)',
          default: 'rgba(148, 163, 184, 0.2)',
          focus: 'rgba(59, 130, 246, 0.5)',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        'panel': '0 1px 0 0 rgba(255,255,255,0.03) inset, 0 12px 32px -12px rgba(2, 6, 23, 0.75)',
        'glow-blue': '0 0 24px -4px rgba(59, 130, 246, 0.35)',
        'glow-violet': '0 0 24px -4px rgba(139, 92, 246, 0.35)',
        'glow-high': '0 0 20px -4px rgba(239, 68, 68, 0.35)',
      },
      backgroundImage: {
        'soc-grid':
          'linear-gradient(to right, rgba(148, 163, 184, 0.04) 1px, transparent 1px), linear-gradient(to bottom, rgba(148, 163, 184, 0.04) 1px, transparent 1px)',
        'hero-radial':
          'radial-gradient(ellipse 80% 50% at 50% -20%, rgba(59, 130, 246, 0.16), rgba(139, 92, 246, 0.08), transparent)',
      },
      animation: {
        'fade-in': 'fadeIn 0.35s ease-out forwards',
        'slide-up': 'slideUp 0.4s cubic-bezier(0.16, 1, 0.3, 1) forwards',
        'pulse-slow': 'pulseSlow 3s ease-in-out infinite',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        slideUp: {
          '0%': { opacity: '0', transform: 'translateY(8px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        pulseSlow: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.55' },
        },
      },
    },
  },
  plugins: [],
};
