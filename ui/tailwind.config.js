module.exports = {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        omega: { 
                 bg: "#050710", 
                 panel: "#0d1220", 
                 glass: "rgba(13, 18, 32, 0.86)",
                 cyan: "#21e6ff", 
                 magenta: "#b54cff", 
                 gold: "#d6a84a", 
                 green: "#00ffae", 
                 amber: "#ffb020", 
                 orange: "#ff6a3d",
                 red: "#ff3b57",
                 slate: "#8a93a6",
                 blue: "#2b6fff", 
                 purple: "#6d28d9", 
                 pink: "#ff2edc" },
        military: { 500: "#2e8b57", 800: "#004d00", 900: "#003300", glow: "#32cd32" } 
      },
      fontFamily: { sans: ["Rajdhani", "sans-serif"], mono: ["Share Tech Mono", "monospace"] },
      boxShadow: { 
        "hologram": "0 0 18px rgba(33, 230, 255, 0.12), inset 0 0 24px rgba(33, 230, 255, 0.06)",
        "laser": "0 0 12px #21e6ff, 0 0 28px rgba(33,230,255,0.85)",
        "radar-deep": "0 0 30px rgba(0, 77, 0, 0.8), inset 0 0 50px rgba(0, 51, 0, 0.9)"
      },
      animation: {
        'spin-slow': 'spin 10s linear infinite',
        'radar-scan': 'scan 4s linear infinite',
        'pulse-glow': 'pulse-glow 2s ease-in-out infinite',
      },
      keyframes: {
        scan: { '0%': { transform: 'rotate(0deg)' }, '100%': { transform: 'rotate(360deg)' } },
        'pulse-glow': {
          '0%, 100%': { opacity: 1, transform: 'scale(1)' },
          '50%': { opacity: 0.5, transform: 'scale(1.05)' }
        }
      }
    }
  },
  plugins: []
}