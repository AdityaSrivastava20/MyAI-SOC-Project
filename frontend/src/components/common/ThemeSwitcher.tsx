import React from 'react';
import { THEMES, ThemeId, useTheme } from '../../theme/ThemeContext';

export const ThemeSwitcher: React.FC = () => {
  const { themeId, setThemeId } = useTheme();

  return (
    <div className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-black/40 px-2.5 py-1 backdrop-blur-md">
      {(Object.keys(THEMES) as ThemeId[]).map((id) => {
        const t = THEMES[id];
        const active = id === themeId;
        return (
          <button
            key={id}
            type="button"
            title={t.label}
            onClick={() => setThemeId(id)}
            className={`flex cursor-pointer items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium transition ${
              active ? 'bg-white/15 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: t.swatch }} />
            <span className="hidden md:inline">{t.label.split(' ')[0]}</span>
          </button>
        );
      })}
    </div>
  );
};
