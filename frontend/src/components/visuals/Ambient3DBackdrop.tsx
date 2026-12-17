import React, { useEffect, useRef } from 'react';
import { useTheme } from '../../theme/ThemeContext';

export const Ambient3DBackdrop: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const { theme } = useTheme();
  const themeRef = useRef(theme);
  themeRef.current = theme;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener('resize', handleResize);

    const dots = Array.from({ length: 55 }, () => ({
      x: (Math.random() - 0.5) * 1600,
      y: (Math.random() - 0.5) * 900,
      z: Math.random() * 1000 + 80,
    }));

    const fov = 560;

    function render() {
      if (!ctx) return;
      const activeTheme = themeRef.current;
      ctx.clearRect(0, 0, width, height);
      for (const d of dots) {
        d.z -= 0.7;
        if (d.z <= 40) {
          d.z = 1040;
          d.x = (Math.random() - 0.5) * 1600;
          d.y = (Math.random() - 0.5) * 900;
        }
        const scale = fov / (fov + d.z);
        const sx = width * 0.5 + d.x * scale;
        const sy = height * 0.5 + d.y * scale;
        const alpha = Math.min(0.36, (1 - d.z / 1080) * 0.40);
        ctx.fillStyle = `rgba(${activeTheme.particleRgb}, ${alpha})`;
        ctx.beginPath();
        ctx.arc(sx, sy, Math.max(0.8, 2 * scale), 0, Math.PI * 2);
        ctx.fill();
      }
      animId = requestAnimationFrame(render);
    }

    render();
    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  return (
    <>
      <canvas ref={canvasRef} className="pointer-events-none fixed inset-0 z-0 opacity-80" />
      <div
        className="pointer-events-none fixed -top-40 right-10 z-0 h-96 w-96 rounded-full opacity-15 blur-[130px]"
        style={{ backgroundColor: theme.accentHex }}
      />
    </>
  );
};
