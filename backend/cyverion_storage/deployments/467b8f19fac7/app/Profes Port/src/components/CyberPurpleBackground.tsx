import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { createDigitalGlobe } from './three/DigitalGlobe';
import { createParticleWaveField } from './three/ParticleWaveField';

export default function CyberPurpleBackground() {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    let prefersReducedMotion = motionQuery.matches;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        powerPreference: 'high-performance',
        alpha: true,
      });
    } catch {
      return;
    }

    const width = container.clientWidth || window.innerWidth;
    const height = container.clientHeight || window.innerHeight;
    const isMobile = width < 768;
    const dpr = Math.min(window.devicePixelRatio || 1, isMobile ? 1.5 : 2);

    renderer.setPixelRatio(dpr);
    renderer.setSize(width, height);
    renderer.setClearColor(0x08030f, 1);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x08030f);

    const camera = new THREE.PerspectiveCamera(48, width / height, 0.1, 120);
    camera.position.set(0, 1.2, 22);

    const globe = createDigitalGlobe(isMobile);
    globe.updatePlacement(width, height, window.scrollY || 0);
    scene.add(globe.group);

    const waveField = createParticleWaveField(isMobile, dpr);
    scene.add(waveField.group);

    const targetMouse = new THREE.Vector2(0, 0);
    const smoothMouse = new THREE.Vector2(0, 0);
    let lastPointerMoveAt = 0;
    let currentScrollY = window.scrollY || 0;

    const handlePointerMove = (e: PointerEvent) => {
      const nx = (e.clientX / Math.max(window.innerWidth, 1)) * 2 - 1;
      const ny = -((e.clientY / Math.max(window.innerHeight, 1)) * 2 - 1);
      targetMouse.set(nx, ny);
      lastPointerMoveAt = performance.now();
    };

    const handlePointerLeave = () => {
      targetMouse.set(0, 0);
    };

    const handleScroll = () => {
      currentScrollY = window.scrollY || 0;
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      globe.updatePlacement(w, h, currentScrollY);
    };

    const handleResize = () => {
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      const mobile = w < 768;
      const ratio = Math.min(window.devicePixelRatio || 1, mobile ? 1.5 : 2);

      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setPixelRatio(ratio);
      renderer.setSize(w, h);
      waveField.setPixelRatio(ratio);
      globe.updatePlacement(w, h, window.scrollY || 0);
    };

    let animId = 0;
    let lastTime = performance.now();
    let elapsed = 0;
    let isPageHidden = document.visibilityState === 'hidden';

    const renderFrame = (now: number) => {
      if (isPageHidden) return;

      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;

      if (!prefersReducedMotion) {
        elapsed += dt;

        // Decay globe mouse offset smoothly back to idle when pointer is stationary
        const pointerActive = now - lastPointerMoveAt < 1800;
        const globeMouseX = pointerActive ? smoothMouse.x : 0;
        const globeMouseY = pointerActive ? smoothMouse.y : 0;

        globe.update(dt, elapsed, globeMouseX, globeMouseY);
      }

      smoothMouse.lerp(targetMouse, 0.05);
      waveField.update(elapsed, smoothMouse.x, smoothMouse.y, currentScrollY);

      renderer.render(scene, camera);

      if (!prefersReducedMotion && !isPageHidden) {
        animId = requestAnimationFrame(renderFrame);
      }
    };

    const handleVisibilityChange = () => {
      isPageHidden = document.visibilityState === 'hidden';
      if (isPageHidden) {
        cancelAnimationFrame(animId);
        animId = 0;
      } else {
        lastTime = performance.now();
        if (prefersReducedMotion) {
          renderer.render(scene, camera);
        } else {
          animId = requestAnimationFrame(renderFrame);
        }
      }
    };

    const handleMotionChange = () => {
      prefersReducedMotion = motionQuery.matches;
      cancelAnimationFrame(animId);
      if (prefersReducedMotion) {
        renderer.render(scene, camera);
      } else if (!isPageHidden) {
        lastTime = performance.now();
        animId = requestAnimationFrame(renderFrame);
      }
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('scroll', handleScroll, { passive: true });
    window.addEventListener('resize', handleResize);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    motionQuery.addEventListener('change', handleMotionChange);

    if (prefersReducedMotion) {
      renderer.render(scene, camera);
    } else if (!isPageHidden) {
      animId = requestAnimationFrame(renderFrame);
    }

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('scroll', handleScroll);
      window.removeEventListener('resize', handleResize);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      motionQuery.removeEventListener('change', handleMotionChange);

      globe.dispose();
      waveField.dispose();
      renderer.dispose();

      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  return (
    <div
      ref={containerRef}
      aria-hidden="true"
      className="fixed inset-0 z-0 pointer-events-none select-none overflow-hidden"
    />
  );
}
