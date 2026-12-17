import React, { createContext, useContext, useEffect, useState } from 'react';

export type ThemeId = 'solar' | 'sakura' | 'cobalt' | 'emerald';

export interface ThemePalette {
  id: ThemeId;
  label: string;
  swatch: string;
  particleRgb: string;
  wireRgb: string;
  ringColor: string;
  accentHex: string;
}

export const THEMES: Record<ThemeId, ThemePalette> = {
  solar: {
    id: 'solar',
    label: 'Solar Gold',
    swatch: '#f59e0b',
    particleRgb: '251, 191, 36',
    wireRgb: '245, 158, 11',
    ringColor: 'rgba(45, 212, 191, 0.45)',
    accentHex: '#f59e0b',
  },
  sakura: {
    id: 'sakura',
    label: 'Neon Sakura',
    swatch: '#ec4899',
    particleRgb: '244, 114, 182',
    wireRgb: '236, 72, 153',
    ringColor: 'rgba(56, 189, 248, 0.45)',
    accentHex: '#ec4899',
  },
  cobalt: {
    id: 'cobalt',
    label: 'Cobalt Lime',
    swatch: '#3b82f6',
    particleRgb: '96, 165, 250',
    wireRgb: '59, 130, 246',
    ringColor: 'rgba(132, 204, 22, 0.45)',
    accentHex: '#3b82f6',
  },
  emerald: {
    id: 'emerald',
    label: 'Emerald',
    swatch: '#10b981',
    particleRgb: '52, 211, 153',
    wireRgb: '16, 185, 129',
    ringColor: 'rgba(163, 230, 53, 0.40)',
    accentHex: '#10b981',
  },
};

interface ThemeContextValue {
  theme: ThemePalette;
  themeId: ThemeId;
  setThemeId: (id: ThemeId) => void;
}

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [themeId, setThemeId] = useState<ThemeId>(() => {
    const saved = localStorage.getItem('aisoc_theme_v2') as ThemeId | null;
    return saved && saved in THEMES ? saved : 'solar';
  });

  useEffect(() => {
    localStorage.setItem('aisoc_theme_v2', themeId);
    document.documentElement.setAttribute('data-theme', themeId);
  }, [themeId]);

  return (
    <ThemeContext.Provider value={{ theme: THEMES[themeId], themeId, setThemeId }}>
      {children}
    </ThemeContext.Provider>
  );
};

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used inside ThemeProvider');
  return ctx;
}
