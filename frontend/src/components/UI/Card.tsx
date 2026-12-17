import React, { useState } from 'react';

interface CardProps {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  className?: string;
  interactive3D?: boolean;
  children: React.ReactNode;
}

export const Card: React.FC<CardProps> = ({
  title,
  subtitle,
  action,
  className = '',
  interactive3D = true,
  children,
}) => {
  const [tilt, setTilt] = useState({ rx: 0, ry: 0 });

  const onMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!interactive3D) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    setTilt({
      rx: (0.5 - py) * 3.5,
      ry: (px - 0.5) * 4.5,
    });
  };

  const onLeave = () => {
    if (interactive3D) setTilt({ rx: 0, ry: 0 });
  };

  return (
    <div className="perspective-1200">
      <div
        onMouseMove={onMove}
        onMouseLeave={onLeave}
        style={
          interactive3D
            ? {
                transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry}deg)`,
                transition: tilt.rx === 0 && tilt.ry === 0 ? 'transform 0.35s ease-out' : 'transform 0.08s linear',
              }
            : undefined
        }
        className={`soc-surface relative overflow-hidden rounded-2xl border p-5 shadow-[0_14px_35px_rgba(0,0,0,0.45)] backdrop-blur-md transition-colors ${className}`}
      >
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-60"
          style={{ background: 'linear-gradient(90deg, transparent, var(--soc-accent), transparent)' }}
        />
        {(title || action) && (
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              {title && <h3 className="text-base font-semibold text-slate-100">{title}</h3>}
              {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
            </div>
            {action}
          </div>
        )}
        {children}
      </div>
    </div>
  );
};
