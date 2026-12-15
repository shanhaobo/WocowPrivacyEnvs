/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        console: {
          canvas: '#090e16',
          panel: '#111b29',
          border: '#2b3c51',
          text: '#eef6ff',
          muted: '#a6b8ce',
          accent: '#5ce1e6',
        },
        risk: {
          high: '#ff778b',
          medium: '#ffc166',
          low: '#87bfff',
          pass: '#56e6ab',
        },
      },
      fontFamily: {
        sans: ['Segoe UI Variable', 'Segoe UI', 'Microsoft YaHei UI', 'sans-serif'],
        mono: ['Cascadia Mono', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
}
