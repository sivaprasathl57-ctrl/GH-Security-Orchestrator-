import React, { useEffect, useRef, useState } from 'react';

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  radius: number;
  alpha: number;
  decay: number;
  color: string;
  phase: number;
  isPetal: boolean;
}

interface Ripple {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  color: string;
}

// Cyber violet, neon magenta, and golden yellow cursor palette
const CURSOR_PALETTE = [
  '#EF00FF', // neon magenta
  '#9747FF', // electric violet
  '#B975FF', // soft violet
  '#FFD447', // golden yellow
  '#F8F7FC', // crisp highlight
];

const INTERACTIVE_SELECTOR =
  'a, button, [role="button"], input, textarea, select, label, .cyber-card, .cyber-badge, [data-cursor="pointer"]';

export default function MagicCursor() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const coreRef = useRef<HTMLDivElement | null>(null);

  const [enabled, setEnabled] = useState(false);
  const [isHovering, setIsHovering] = useState(false);
  const [isPressed, setIsPressed] = useState(false);
  const [isVisible, setIsVisible] = useState(false);

  const stateRef = useRef({
    lastSpawnX: -100,
    lastSpawnY: -100,
    hovering: false,
    pressed: false,
    visible: false,
  });

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const finePointer = window.matchMedia('(pointer: fine)');
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

    const updateEnabled = () => {
      const active = finePointer.matches && !reducedMotion.matches;
      setEnabled(active);
      document.documentElement.classList.toggle('magic-cursor-active', active);
    };

    updateEnabled();
    finePointer.addEventListener('change', updateEnabled);
    reducedMotion.addEventListener('change', updateEnabled);

    return () => {
      finePointer.removeEventListener('change', updateEnabled);
      reducedMotion.removeEventListener('change', updateEnabled);
      document.documentElement.classList.remove('magic-cursor-active');
    };
  }, []);

  useEffect(() => {
    if (!enabled) return;

    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const particles: Particle[] = [];
    const ripples: Ripple[] = [];

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resizeCanvas = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    const spawnParticles = (x: number, y: number, count: number, burst = false) => {
      for (let i = 0; i < count; i++) {
        const angle = Math.random() * Math.PI * 2;
        const speed = burst ? 1.2 + Math.random() * 2.8 : 0.25 + Math.random() * 0.85;
        particles.push({
          x: x + (Math.random() - 0.5) * 6,
          y: y + (Math.random() - 0.5) * 6,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed - (burst ? 0.3 : 0.35),
          radius: burst ? 1.8 + Math.random() * 2.2 : 1.1 + Math.random() * 1.9,
          alpha: burst ? 0.95 : 0.78,
          decay: burst ? 0.022 + Math.random() * 0.014 : 0.018 + Math.random() * 0.012,
          color: CURSOR_PALETTE[Math.floor(Math.random() * CURSOR_PALETTE.length)],
          phase: Math.random() * Math.PI * 2,
          isPetal: Math.random() > 0.62,
        });
      }
      if (particles.length > 90) {
        particles.splice(0, particles.length - 90);
      }
    };

    const handlePointerMove = (e: PointerEvent) => {
      const s = stateRef.current;

      if (!s.visible) {
        s.lastSpawnX = e.clientX;
        s.lastSpawnY = e.clientY;
        s.visible = true;
        setIsVisible(true);
      }

      if (coreRef.current) {
        coreRef.current.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0)`;
      }

      const target = e.target as HTMLElement | null;
      const interactive = Boolean(target && target.closest(INTERACTIVE_SELECTOR));
      if (interactive !== s.hovering) {
        s.hovering = interactive;
        setIsHovering(interactive);
      }

      const dx = e.clientX - s.lastSpawnX;
      const dy = e.clientY - s.lastSpawnY;
      const dist = Math.hypot(dx, dy);
      if (dist > 10) {
        spawnParticles(e.clientX, e.clientY, interactive ? 2 : 1, false);
        s.lastSpawnX = e.clientX;
        s.lastSpawnY = e.clientY;
      }
    };

    const handlePointerDown = (e: PointerEvent) => {
      const s = stateRef.current;
      s.pressed = true;
      setIsPressed(true);
      spawnParticles(e.clientX, e.clientY, 12, true);
      ripples.push({
        x: e.clientX,
        y: e.clientY,
        radius: 6,
        maxRadius: s.hovering ? 42 : 34,
        alpha: 0.75,
        color: s.hovering ? '#c4b5fd' : '#67e8f9',
      });
    };

    const handlePointerUp = () => {
      stateRef.current.pressed = false;
      setIsPressed(false);
    };

    const handlePointerLeave = () => {
      stateRef.current.visible = false;
      setIsVisible(false);
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('pointerdown', handlePointerDown, { passive: true });
    window.addEventListener('pointerup', handlePointerUp, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('blur', handlePointerLeave);

    let rafId = 0;
    let time = 0;
    let isHidden = document.visibilityState === 'hidden';

    const render = () => {
      if (isHidden) return;
      time += 0.016;

      ctx.clearRect(0, 0, width, height);

      // Draw expanding click ripples
      for (let i = ripples.length - 1; i >= 0; i--) {
        const r = ripples[i];
        r.radius += (r.maxRadius - r.radius) * 0.14;
        r.alpha -= 0.032;

        if (r.alpha <= 0.02) {
          ripples.splice(i, 1);
          continue;
        }

        ctx.save();
        ctx.beginPath();
        ctx.arc(r.x, r.y, r.radius, 0, Math.PI * 2);
        ctx.strokeStyle = r.color;
        ctx.globalAlpha = r.alpha;
        ctx.lineWidth = 1.4;
        ctx.shadowBlur = 10;
        ctx.shadowColor = r.color;
        ctx.stroke();
        ctx.restore();
      }

      // Draw trailing nocturnal pollen & star motes
      for (let i = particles.length - 1; i >= 0; i--) {
        const p = particles[i];
        p.x += p.vx + Math.sin(time * 4 + p.phase) * 0.18;
        p.y += p.vy;
        p.vx *= 0.97;
        p.vy *= 0.97;
        p.alpha -= p.decay;

        if (p.alpha <= 0.02) {
          particles.splice(i, 1);
          continue;
        }

        ctx.save();
        ctx.globalAlpha = p.alpha;
        ctx.fillStyle = p.color;
        ctx.shadowBlur = 10;
        ctx.shadowColor = p.color;

        if (p.isPetal) {
          // 4-point star / blossom spark matching NightValley motes
          ctx.translate(p.x, p.y);
          ctx.rotate(time * 2 + p.phase);
          const r = p.radius * 1.45;
          ctx.beginPath();
          ctx.moveTo(0, -r);
          ctx.quadraticCurveTo(r * 0.25, -r * 0.25, r, 0);
          ctx.quadraticCurveTo(r * 0.25, r * 0.25, 0, r);
          ctx.quadraticCurveTo(-r * 0.25, r * 0.25, -r, 0);
          ctx.quadraticCurveTo(-r * 0.25, -r * 0.25, 0, -r);
          ctx.fill();
        } else {
          ctx.beginPath();
          ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();
      }

      if (!isHidden) {
        rafId = requestAnimationFrame(render);
      }
    };

    const handleVisibilityChange = () => {
      isHidden = document.visibilityState === 'hidden';
      if (isHidden) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      } else {
        rafId = requestAnimationFrame(render);
      }
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    if (!isHidden) {
      rafId = requestAnimationFrame(render);
    }

    return () => {
      cancelAnimationFrame(rafId);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('resize', resizeCanvas);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerdown', handlePointerDown);
      window.removeEventListener('pointerup', handlePointerUp);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('blur', handlePointerLeave);
    };
  }, [enabled]);

  if (!enabled) return null;

  return (
    <div
      aria-hidden="true"
      className={`fixed inset-0 pointer-events-none z-[9999] transition-opacity duration-300 ${
        isVisible ? 'opacity-100' : 'opacity-0'
      }`}
    >
      {/* Bioluminescent Particle & Ripple Canvas */}
      <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />

      {/* Zero-Lag Precision Core Orb */}
      <div
        ref={coreRef}
        className="fixed top-0 left-0 -ml-1.5 -mt-1.5 w-3 h-3 will-change-transform pointer-events-none flex items-center justify-center"
      >
        <span
          className={`block rounded-full transition-all duration-150 ${
            isPressed
              ? 'w-1.5 h-1.5 bg-[#FFD54A] shadow-[0_0_14px_#FFD54A]'
              : isHovering
              ? 'w-2 h-2 bg-white shadow-[0_0_14px_#F000FF,0_0_6px_#FFD54A]'
              : 'w-2 h-2 bg-[#F000FF] shadow-[0_0_12px_#A020F0,0_0_4px_#FFFFFF]'
          }`}
        />
      </div>
    </div>
  );
}
