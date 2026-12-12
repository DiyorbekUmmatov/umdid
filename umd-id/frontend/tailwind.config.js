/** @type {import('tailwindcss').Config} */

/*
 * UMD ID design tokens — Tailwind layer.
 *
 * Primitive ramps live here (neutral, ink, brand) and are deliberately mapped
 * over Tailwind's legacy names (slate, navy, blue, indigo, purple, violet)
 * so every screen draws from one restrained palette: one neutral scale,
 * one brand accent, and the semantic status colours (emerald, amber, red,
 * rose). Semantic aliases (background, surface, fg, line, ...) read CSS
 * variables defined in app/globals.css.
 */

const neutral = {
  50: "#fafafa",
  100: "#f4f4f5",
  200: "#e4e4e7",
  300: "#d4d4d8",
  400: "#a1a1aa",
  500: "#76767f",
  600: "#52525b",
  700: "#3a3a40",
  800: "#26262a",
  900: "#18181b",
  950: "#0f0f11",
};

// Ink — page and surface backgrounds (dark UI)
const ink = {
  950: "#08080a",
  900: "#0b0b0d",
  800: "#111114",
  700: "#16161a",
  600: "#202024",
};

// Brand — signal orange, used sparingly for emphasis, focus and links
const brand = {
  50: "#fff5ef",
  100: "#ffe7d8",
  200: "#ffcaad",
  300: "#ffa678",
  400: "#ff8247",
  500: "#f36522",
  600: "#cf4c12",
  700: "#a83c0f",
  800: "#873212",
  900: "#6e2b13",
  950: "#3c1407",
};

const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;

module.exports = {
  darkMode: ["class"],
  content: [
    "./pages/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
    "./app/**/*.{ts,tsx}",
    "./src/**/*.{ts,tsx}",
  ],
  theme: {
    container: {
      center: true,
      padding: "1.5rem",
      screens: { "2xl": "1280px" },
    },
    extend: {
      fontFamily: {
        sans: ["var(--font-ui)", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        display: ["var(--font-display)", "var(--font-ui)", "system-ui", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      fontSize: {
        // Slightly larger "xs" so dense UI copy stays readable
        xs: ["0.8125rem", { lineHeight: "1.25rem" }],
      },
      letterSpacing: {
        display: "-0.02em",
        tightest: "-0.035em",
      },
      colors: {
        // Primitive ramps (legacy names remapped onto the UMD ID palette)
        slate: neutral,
        zinc: neutral,
        gray: neutral,
        navy: ink,
        ink,
        brand: { ...brand, DEFAULT: brand[500] },
        blue: brand,
        indigo: brand,
        purple: brand,
        violet: brand,
        sky: brand,
        cyan: brand,

        // Semantic aliases (CSS variables, see globals.css)
        background: v("background"),
        surface: {
          DEFAULT: v("surface"),
          raised: v("surface-raised"),
          sunken: v("surface-sunken"),
        },
        fg: {
          DEFAULT: v("fg"),
          muted: v("fg-muted"),
          subtle: v("fg-subtle"),
        },
        line: {
          DEFAULT: v("line"),
          strong: v("line-strong"),
        },
        border: v("line"),
        input: v("line-strong"),
        ring: v("ring"),
        foreground: v("fg"),
        primary: { DEFAULT: v("primary"), foreground: v("primary-fg") },
        accent: { DEFAULT: v("accent"), foreground: v("accent-fg") },
        muted: { DEFAULT: v("surface-raised"), foreground: v("fg-muted") },
        card: { DEFAULT: v("surface"), foreground: v("fg") },
        success: v("success"),
        warning: v("warning"),
        danger: v("danger"),
        destructive: { DEFAULT: v("danger"), foreground: v("fg") },
      },
      borderRadius: {
        sm: "4px",
        DEFAULT: "6px",
        md: "6px",
        lg: "8px",
        xl: "10px",
        "2xl": "12px",
        "3xl": "16px",
      },
      boxShadow: {
        sm: "0 1px 2px 0 rgb(0 0 0 / 0.35)",
        DEFAULT: "0 1px 3px 0 rgb(0 0 0 / 0.4), 0 1px 2px -1px rgb(0 0 0 / 0.4)",
        md: "0 4px 12px -2px rgb(0 0 0 / 0.45)",
        lg: "0 10px 24px -6px rgb(0 0 0 / 0.5)",
        xl: "0 16px 40px -8px rgb(0 0 0 / 0.55)",
        "2xl": "0 24px 60px -12px rgb(0 0 0 / 0.6)",
      },
      keyframes: {
        "scan-line": {
          "0%": { transform: "translateY(-100%)" },
          "100%": { transform: "translateY(1000%)" },
        },
      },
      animation: {
        "scan-line": "scan-line 3s linear infinite",
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
};
