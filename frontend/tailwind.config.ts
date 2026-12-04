import type { Config } from 'tailwindcss';

/**
 * Tailwind configuration for the Bastion Green theme.
 * - Defines the `brand` color scale.
 * - Maps CSS-variable-backed surface, border, text, and primary tokens.
 * - Exposes semantic verdict palettes (`allow`, `deny`, `ask`, `drift`) with fg, soft, border, and accent.
 * - Uses class-based dark mode.
 */
const config: Config = {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx,html,css}'],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
      borderRadius: {
        bubble: '16px',
        card: '12px',
        control: '10px',
      },
      boxShadow: {
        soft: 'var(--shadow-soft)',
        'shield-glow': 'var(--shield-glow)',
      },
      transitionDuration: {
        DEFAULT: '250ms',
      },
      colors: {
        bg: 'var(--bg)',
        surface: 'var(--surface)',
        'surface-2': 'var(--surface-2)',
        border: 'var(--border)',
        text: 'var(--text)',
        'text-muted': 'var(--text-muted)',
        primary: 'var(--primary)',
        'primary-hover': 'var(--primary-hover)',
        'primary-soft': 'var(--primary-soft)',
        ring: 'var(--ring)',
        brand: {
          50: '#F2FBF5',
          100: '#DDF4E4',
          200: '#BCE8CB',
          300: '#8DD5A8',
          400: '#55BB80',
          500: '#2FA062',
          600: '#1F8450',
          700: '#196842',
          800: '#165337',
          900: '#12432E',
          950: '#0A261A',
        },
        allow: {
          DEFAULT: 'var(--allow-fg)',
          fg: 'var(--allow-fg)',
          soft: 'var(--allow-soft)',
          border: 'var(--allow-border)',
          accent: 'var(--allow-accent)',
        },
        deny: {
          DEFAULT: 'var(--deny-fg)',
          fg: 'var(--deny-fg)',
          soft: 'var(--deny-soft)',
          border: 'var(--deny-border)',
          accent: 'var(--deny-accent)',
        },
        ask: {
          DEFAULT: 'var(--ask-fg)',
          fg: 'var(--ask-fg)',
          soft: 'var(--ask-soft)',
          border: 'var(--ask-border)',
          accent: 'var(--ask-accent)',
        },
        drift: {
          DEFAULT: 'var(--drift-fg)',
          fg: 'var(--drift-fg)',
          soft: 'var(--drift-soft)',
          border: 'var(--drift-border)',
          accent: 'var(--drift-accent)',
        },
      },
    },
  },
  plugins: [],
} satisfies Config;

export default config;
