import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        "bg-primary": "#070b14",
        "bg-panel": "#0f172a",
        "bg-muted": "#111827",
        "text-primary": "#e5e7eb",
        "text-muted": "#9ca3af",
        "accent-cyan": "#22d3ee",
        "accent-gold": "#f59e0b",
        "risk-high": "#ef4444",
        "risk-medium": "#f59e0b",
        "risk-low": "#10b981",
      },
      boxShadow: {
        panel: "0 12px 40px rgba(0, 0, 0, 0.35)",
      },
    },
  },
  plugins: [],
} satisfies Config;
