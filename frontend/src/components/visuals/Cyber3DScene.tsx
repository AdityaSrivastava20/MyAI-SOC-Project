import React, { useEffect, useRef } from 'react';
import { useTheme } from '../../theme/ThemeContext';

interface Point3D {
  x: number;
  y: number;
  z: number;
  isThreat?: boolean;
}

interface AttackRay {
  angleA: number;
  angleB: number;
  progress: number;
  speed: number;
  color: string;
}

export const Cyber3DScene: React.FC = () => {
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

    const mouse = { x: 0, y: 0, targetX: 0, targetY: 0 };

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };

    const handleMouseMove = (e: MouseEvent) => {
      mouse.targetX = (e.clientX / Math.max(width, 1) - 0.5) * 2;
      mouse.targetY = (e.clientY / Math.max(height, 1) - 0.5) * 2;
    };

    window.addEventListener('resize', handleResize);
    window.addEventListener('mousemove', handleMouseMove);

    const N = 140;
    const radius = 195;
    const sphereNodes: Point3D[] = [];
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < N; i++) {
      const y = 1 - (i / (N - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const theta = goldenAngle * i;
      sphereNodes.push({
        x: Math.cos(theta) * r * radius,
        y: y * radius,
        z: Math.sin(theta) * r * radius,
        isThreat: i % 19 === 0,
      });
    }

    const edges: Array<[number, number]> = [];
    for (let i = 0; i < N; i++) {
      for (let j = i + 1; j < N; j++) {
        const dx = sphereNodes[i].x - sphereNodes[j].x;
        const dy = sphereNodes[i].y - sphereNodes[j].y;
        const dz = sphereNodes[i].z - sphereNodes[j].z;
        const dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
        if (dist < 76) edges.push([i, j]);
      }
    }

    const particles: Point3D[] = Array.from({ length: 120 }, () => ({
      x: (Math.random() - 0.5) * 1800,
      y: (Math.random() - 0.5) * 1100,
      z: Math.random() * 1100,
    }));

    const rays: AttackRay[] = Array.from({ length: 7 }, (_, idx) => ({
      angleA: Math.random() * Math.PI * 2,
      angleB: (Math.random() - 0.5) * Math.PI,
      progress: idx / 7,
      speed: 0.008 + Math.random() * 0.006,
      color: idx % 2 === 0 ? '#f43f5e' : '#fbbf24',
    }));

    function rotatePoint(p: Point3D, rotY: number, rotX: number): Point3D {
      const cosY = Math.cos(rotY);
      const sinY = Math.sin(rotY);
      const x1 = p.x * cosY - p.z * sinY;
      const z1 = p.z * cosY + p.x * sinY;
      const cosX = Math.cos(rotX);
      const sinX = Math.sin(rotX);
      const y2 = p.y * cosX - z1 * sinX;
      const z2 = z1 * cosX + p.y * sinX;
      return { x: x1, y: y2, z: z2, isThreat: p.isThreat };
    }

    let baseYaw = 0;

    function render() {
      if (!ctx) return;
      const activeTheme = themeRef.current;
      ctx.clearRect(0, 0, width, height);

      mouse.x += (mouse.targetX - mouse.x) * 0.05;
      mouse.y += (mouse.targetY - mouse.y) * 0.05;
      baseYaw += 0.0045;

      const rotY = baseYaw + mouse.x * 0.65;
      const rotX = 0.25 + mouse.y * 0.45;
      const fov = 620;
      const centerX = width < 1024 ? width * 0.5 : width * 0.30;
      const centerY = height * 0.52;

      for (const pt of particles) {
        pt.z -= 2.2;
        if (pt.z <= 10) {
          pt.z = 1100;
          pt.x = (Math.random() - 0.5) * 1800;
          pt.y = (Math.random() - 0.5) * 1100;
        }
        const scale = fov / (fov + pt.z);
        const sx = width * 0.5 + (pt.x - mouse.x * 80) * scale;
        const sy = height * 0.5 + (pt.y - mouse.y * 80) * scale;
        const alpha = Math.min(0.75, (1 - pt.z / 1100) * 0.8);
        ctx.fillStyle = `rgba(${activeTheme.particleRgb}, ${alpha})`;
        ctx.beginPath();
        ctx.arc(sx, sy, Math.max(0.8, 2.2 * scale), 0, Math.PI * 2);
        ctx.fill();
      }

      const projected = sphereNodes.map((n) => {
        const r = rotatePoint(n, rotY, rotX);
        const scale = fov / (fov + r.z + 240);
        return {
          sx: centerX + r.x * scale,
          sy: centerY + r.y * scale,
          z: r.z,
          scale,
          isThreat: r.isThreat,
        };
      });

      for (const [i, j] of edges) {
        const a = projected[i];
        const b = projected[j];
        const depthAlpha = Math.max(0.06, Math.min(0.45, (1 - (a.z + b.z) / (2 * radius)) * 0.28 + 0.14));
        ctx.strokeStyle = `rgba(${activeTheme.wireRgb}, ${depthAlpha})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(a.sx, a.sy);
        ctx.lineTo(b.sx, b.sy);
        ctx.stroke();
      }

      const ringRadius = 265;
      ctx.beginPath();
      for (let step = 0; step <= 72; step++) {
        const ang = (step / 72) * Math.PI * 2;
        const rp = rotatePoint(
          { x: Math.cos(ang) * ringRadius, y: Math.sin(ang) * 45, z: Math.sin(ang) * ringRadius },
          rotY * 1.4,
          rotX + 0.35
        );
        const sc = fov / (fov + rp.z + 240);
        const rx = centerX + rp.x * sc;
        const ry = centerY + rp.y * sc;
        if (step === 0) ctx.moveTo(rx, ry);
        else ctx.lineTo(rx, ry);
      }
      ctx.strokeStyle = activeTheme.ringColor;
      ctx.lineWidth = 1.5;
      ctx.stroke();

      for (const ray of rays) {
        ray.progress += ray.speed;
        if (ray.progress >= 1) {
          ray.progress = 0;
          ray.angleA = Math.random() * Math.PI * 2;
          ray.angleB = (Math.random() - 0.5) * Math.PI;
        }
        const dist = 390 - ray.progress * (390 - radius - 22);
        const wx = Math.cos(ray.angleA) * Math.cos(ray.angleB) * dist;
        const wy = Math.sin(ray.angleB) * dist;
        const wz = Math.sin(ray.angleA) * Math.cos(ray.angleB) * dist;

        const rp = rotatePoint({ x: wx, y: wy, z: wz }, rotY, rotX);
        const sc = fov / (fov + rp.z + 240);
        const px = centerX + rp.x * sc;
        const py = centerY + rp.y * sc;

        ctx.fillStyle = ray.progress > 0.85 ? activeTheme.accentHex : ray.color;
        ctx.beginPath();
        ctx.arc(px, py, ray.progress > 0.85 ? 5.5 * sc : 3.2 * sc, 0, Math.PI * 2);
        ctx.fill();
      }

      const sortedIndices = projected
        .map((p, idx) => ({ p, idx }))
        .sort((a, b) => b.p.z - a.p.z);

      for (const { p } of sortedIndices) {
        const bright = Math.max(0.2, Math.min(1, 0.65 - p.z / (radius * 2)));
        ctx.fillStyle = p.isThreat
          ? `rgba(244, 63, 94, ${bright})`
          : `rgba(${activeTheme.particleRgb}, ${bright})`;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, (p.isThreat ? 3.6 : 2.3) * p.scale, 0, Math.PI * 2);
        ctx.fill();
      }

      animId = requestAnimationFrame(render);
    }

    render();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('mousemove', handleMouseMove);
    };
  }, []);

  return <canvas ref={canvasRef} className="pointer-events-none fixed inset-0 z-0" />;
};
