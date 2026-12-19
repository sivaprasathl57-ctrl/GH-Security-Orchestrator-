import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { useRegisterValleyController } from '../context/valleyHooks';

const LOOP_LENGTH = 240;
const HALF_LOOP = LOOP_LENGTH * 0.5;
const TWO_PI = Math.PI * 2;
const K1 = TWO_PI / LOOP_LENGTH;
const K2 = (TWO_PI * 2) / LOOP_LENGTH;
const K3 = (TWO_PI * 3) / LOOP_LENGTH;
const K5 = (TWO_PI * 5) / LOOP_LENGTH;

/** Winding centerline of the valley along periodic Z. */
function getValleyCenterX(z: number): number {
  return Math.sin(z * K1) * 12.0 + Math.cos(z * K2) * 5.5;
}

/** Smooth periodic terrain height creating a recessed valley floor and flanking ridges. */
function getValleyHeight(x: number, z: number): number {
  const cx = getValleyCenterX(z);
  const dx = x - cx;
  const valleyWalls = Math.pow(Math.min(Math.abs(dx) / 28, 1.8), 1.65) * 14.5;
  const rollingHills =
    Math.sin(x * 0.085 + z * K2) * 1.8 +
    Math.cos(x * 0.045 - z * K3) * 1.4 +
    Math.sin(z * K5 + x * 0.14) * 0.65;
  const floorContour = Math.sin(z * K1) * 1.6 + Math.cos(z * K2) * 0.8;
  return valleyWalls + rollingHills + floorContour - 4.2;
}

/** Camera spline height and lateral drift along periodic Z. */
function getCameraPose(z: number, outPos: THREE.Vector3, outLook: THREE.Vector3) {
  const cx = getValleyCenterX(z);
  const baseY = getValleyHeight(cx, z);
  outPos.set(cx + Math.sin(z * K3) * 1.4, baseY + 3.2 + Math.sin(z * K2) * 0.55, z);

  const lookZ = z + 14.0;
  const lcx = getValleyCenterX(lookZ);
  const lBaseY = getValleyHeight(lcx, lookZ);
  outLook.set(lcx + Math.sin(lookZ * K3) * 0.9, lBaseY + 2.3, lookZ);
}

/**
 * Creates a crisp 4K-grade 2048x2048 4x2 botanical sprite sheet
 * (6 sharp high-detail blossoms + 2 crisp botanical foliage leaves).
 */
function createBotanicalAtlas(maxAnisotropy: number): THREE.CanvasTexture {
  const size = 2048;
  const cols = 4;
  const rows = 2;
  const cellW = size / cols;
  const cellH = size / rows;

  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    return new THREE.CanvasTexture(canvas);
  }

  ctx.clearRect(0, 0, size, size);

  const drawFlower = (
    col: number,
    row: number,
    petals: number,
    petalLength: number,
    petalWidth: number,
    innerTint: string,
    outerPetal: string,
    rimColor: string,
    twist = 0
  ) => {
    const cx = col * cellW + cellW * 0.5;
    const cy = row * cellH + cellH * 0.5;
    const rMax = cellW * 0.43;

    ctx.save();
    ctx.translate(cx, cy);

    // Crisp layered petals with defined rim edges and botanical veins (no blurry halo wash)
    for (let i = 0; i < petals; i++) {
      const angle = (i / petals) * TWO_PI + twist;
      ctx.save();
      ctx.rotate(angle);

      const len = rMax * petalLength;
      const wid = rMax * petalWidth;

      const grad = ctx.createLinearGradient(0, 0, len, 0);
      grad.addColorStop(0, 'rgba(255, 254, 248, 0.98)');
      grad.addColorStop(0.32, innerTint);
      grad.addColorStop(0.82, outerPetal);
      grad.addColorStop(1, rimColor);

      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.quadraticCurveTo(len * 0.55, -wid, len, 0);
      ctx.quadraticCurveTo(len * 0.55, wid, 0, 0);
      ctx.closePath();
      ctx.fill();

      // Crisp petal outline for HD edge definition
      ctx.strokeStyle = rimColor;
      ctx.lineWidth = 2.2;
      ctx.stroke();

      // Delicate central petal vein
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.45)';
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(len * 0.14, 0);
      ctx.lineTo(len * 0.82, 0);
      ctx.stroke();

      ctx.restore();
    }

    // Crisp pistil core
    const coreRadius = rMax * 0.13;
    const core = ctx.createRadialGradient(0, 0, 0, 0, 0, coreRadius);
    core.addColorStop(0, 'rgba(255, 255, 255, 1)');
    core.addColorStop(0.7, 'rgba(254, 249, 231, 0.96)');
    core.addColorStop(1, 'rgba(254, 249, 231, 0)');
    ctx.fillStyle = core;
    ctx.beginPath();
    ctx.arc(0, 0, coreRadius, 0, TWO_PI);
    ctx.fill();

    // Sharp micro-stamen dots around the center
    const stamenCount = Math.max(6, petals);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.92)';
    for (let s = 0; s < stamenCount; s++) {
      const a = (s / stamenCount) * TWO_PI + twist * 0.5;
      const sx = Math.cos(a) * rMax * 0.18;
      const sy = Math.sin(a) * rMax * 0.18;
      ctx.beginPath();
      ctx.arc(sx, sy, 2.8, 0, TWO_PI);
      ctx.fill();
    }

    ctx.restore();
  };

  const drawLeaf = (col: number, row: number, doubleBlade: boolean) => {
    const cx = col * cellW + cellW * 0.5;
    const cy = row * cellH + cellH * 0.5;
    const rMax = cellW * 0.42;

    const renderBlade = (angle: number, lenScale: number, widthScale: number) => {
      ctx.save();
      ctx.rotate(angle);
      const len = rMax * lenScale;
      const wid = rMax * widthScale;

      const grad = ctx.createLinearGradient(-rMax * 0.3, 0, len, 0);
      grad.addColorStop(0, 'rgba(15, 76, 68, 0.65)');
      grad.addColorStop(0.45, 'rgba(45, 212, 191, 0.88)');
      grad.addColorStop(1, 'rgba(20, 110, 98, 0.72)');
      ctx.fillStyle = grad;

      ctx.beginPath();
      ctx.moveTo(-rMax * 0.32, 0);
      ctx.quadraticCurveTo(rMax * 0.2, -wid, len, 0);
      ctx.quadraticCurveTo(rMax * 0.2, wid, -rMax * 0.32, 0);
      ctx.closePath();
      ctx.fill();

      // Sharp blade contour
      ctx.strokeStyle = 'rgba(153, 246, 228, 0.65)';
      ctx.lineWidth = 2.0;
      ctx.stroke();

      // Central midrib vein
      ctx.strokeStyle = 'rgba(204, 251, 241, 0.72)';
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      ctx.moveTo(-rMax * 0.25, 0);
      ctx.lineTo(len * 0.88, 0);
      ctx.stroke();

      // Crisp lateral veins
      ctx.strokeStyle = 'rgba(204, 251, 241, 0.36)';
      ctx.lineWidth = 1.2;
      for (let v = 1; v <= 4; v++) {
        const vx = len * (v * 0.17);
        const vSpan = wid * (1 - v * 0.16) * 0.65;
        ctx.beginPath();
        ctx.moveTo(vx, 0);
        ctx.lineTo(vx + len * 0.09, -vSpan);
        ctx.moveTo(vx, 0);
        ctx.lineTo(vx + len * 0.09, vSpan);
        ctx.stroke();
      }

      ctx.restore();
    };

    ctx.save();
    ctx.translate(cx, cy);
    if (doubleBlade) {
      renderBlade(-0.42, 0.92, 0.25);
      renderBlade(0.48, 0.82, 0.23);
    } else {
      renderBlade(-0.2, 1.0, 0.28);
    }
    ctx.restore();
  };

  // 6 crisp, high-definition night blossoms
  drawFlower(0, 0, 5, 0.92, 0.32, 'rgba(245, 239, 226, 0.92)', 'rgba(226, 218, 200, 0.82)', 'rgba(255, 252, 245, 0.72)');
  drawFlower(1, 0, 6, 0.95, 0.23, 'rgba(196, 181, 253, 0.9)', 'rgba(139, 92, 246, 0.82)', 'rgba(221, 214, 254, 0.72)', 0.25);
  drawFlower(2, 0, 8, 0.88, 0.17, 'rgba(165, 243, 252, 0.9)', 'rgba(34, 211, 238, 0.82)', 'rgba(207, 250, 254, 0.75)', 0.1);
  drawFlower(3, 0, 4, 0.94, 0.35, 'rgba(251, 207, 232, 0.88)', 'rgba(244, 114, 182, 0.78)', 'rgba(253, 242, 248, 0.7)', 0.35);
  drawFlower(0, 1, 7, 0.9, 0.21, 'rgba(254, 243, 199, 0.9)', 'rgba(251, 191, 36, 0.76)', 'rgba(254, 249, 195, 0.72)', 0.15);
  drawFlower(1, 1, 5, 0.85, 0.26, 'rgba(153, 246, 228, 0.9)', 'rgba(45, 212, 191, 0.8)', 'rgba(204, 251, 241, 0.74)', 0.5);

  // 2 crisp botanical foliage leaf sprites
  drawLeaf(2, 1, false);
  drawLeaf(3, 1, true);

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.generateMipmaps = true;
  texture.minFilter = THREE.LinearMipmapLinearFilter;
  texture.magFilter = THREE.LinearFilter;
  texture.anisotropy = Math.min(8, maxAnisotropy);
  texture.needsUpdate = true;
  return texture;
}

/** Crisp pinpoint luminous texture for floating night pollen / dust motes. */
function createDustTexture(): THREE.CanvasTexture {
  const size = 256;
  const half = size * 0.5;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(half, half, 0, half, half, half * 0.85);
    grad.addColorStop(0, 'rgba(255, 255, 255, 1)');
    grad.addColorStop(0.18, 'rgba(224, 247, 250, 0.92)');
    grad.addColorStop(0.38, 'rgba(103, 232, 249, 0.28)');
    grad.addColorStop(0.62, 'rgba(167, 139, 250, 0.04)');
    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.minFilter = THREE.LinearMipmapLinearFilter;
  tex.magFilter = THREE.LinearFilter;
  return tex;
}

const VALLEY_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uCameraZ;
  uniform float uLoopLength;
  uniform float uHalfLoop;
  uniform float uPixelRatio;
  uniform vec2 uMouseNdc;
  uniform float uAspect;
  uniform float uHoverMix;

  attribute float aSize;
  attribute float aPhase;
  attribute float aSpriteIndex;
  attribute float aIsLeaf;
  attribute vec3 aColor;
  attribute vec3 aDisperse;

  varying vec3 vColor;
  varying float vAlpha;
  varying float vSpriteIndex;
  varying float vCursorGlow;
  varying float vRotation;

  void main() {
    // Seamless infinite periodic wrapping along the valley Z axis
    float dz = mod(position.z - uCameraZ + uHalfLoop, uLoopLength) - uHalfLoop;
    vec3 worldPos = vec3(position.x, position.y, uCameraZ + dz);

    // Organic breeze sway on blossoms & leaves
    float sway = sin(uTime * 1.15 + aPhase) * 0.22;
    float bob = cos(uTime * 0.85 + aPhase * 1.3) * 0.14;
    worldPos.x += sway * (1.0 - aIsLeaf * 0.35);
    worldPos.y += bob;

    // Hover transition disperses flowers outward into drifting glowing motes
    float swirl = uHoverMix * (1.5 + sin(aPhase) * 0.5);
    worldPos += aDisperse * (uHoverMix * 7.5);
    worldPos.y += uHoverMix * (1.2 + abs(aDisperse.y) * 2.4);
    worldPos.x += sin(uTime * 1.4 + aPhase) * swirl * 0.45;

    vec4 mvPosition = modelViewMatrix * vec4(worldPos, 1.0);
    float dist = max(-mvPosition.z, 0.1);

    // Flowers bloom as they approach; leaves grow along valley ridges
    float flowerBloom = smoothstep(115.0, 20.0, dist);
    flowerBloom = 0.18 + 0.82 * pow(flowerBloom, 1.18);

    float leafGrow = smoothstep(125.0, 48.0, dist) * smoothstep(3.5, 16.0, dist);
    leafGrow = 0.25 + 0.75 * leafGrow;

    float growthFactor = mix(flowerBloom, leafGrow, aIsLeaf);

    // Clean near-lens clip & crisp deep horizon fade
    float nearFade = smoothstep(0.8, 3.2, dist);
    float farFade = 1.0 - smoothstep(82.0, 142.0, dist);

    vec4 projected = projectionMatrix * mvPosition;
    vec2 ndc = projected.xy / max(projected.w, 0.0001);

    // Screen-space cursor repulsion & proximity highlight
    vec2 diff = ndc - uMouseNdc;
    diff.x *= uAspect;
    float mDist = length(diff);

    float pushStrength = smoothstep(0.36, 0.0, mDist);
    pushStrength *= pushStrength;
    vec2 pushDir = mDist > 0.0001 ? diff / mDist : vec2(0.0);

    float distAtten = smoothstep(95.0, 8.0, dist);
    vec2 screenPush = vec2(pushDir.x / max(uAspect, 0.1), pushDir.y) * pushStrength * 0.26 * distAtten;
    projected.xy += screenPush * projected.w;

    vCursorGlow = smoothstep(0.32, 0.0, mDist) * distAtten;
    vColor = aColor;
    vSpriteIndex = aSpriteIndex;
    vRotation = aPhase * 0.75 + sin(uTime * 0.5 + aPhase) * 0.18;

    float hoverSizeBoost = mix(1.0, 0.72 + 0.45 * sin(aPhase + uTime * 2.0) * 0.5 + 0.25, uHoverMix);
    float perspectiveSize = aSize * growthFactor * hoverSizeBoost * (1.0 + vCursorGlow * 0.32);
    gl_PointSize = clamp((perspectiveSize * uPixelRatio * 290.0) / dist, 1.5, 110.0 * uPixelRatio);

    float baseAlpha = mix(0.92, 0.62, aIsLeaf);
    vAlpha = nearFade * farFade * baseAlpha * (1.0 - uHoverMix * 0.15);

    gl_Position = projected;
  }
`;

const VALLEY_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uAtlas;
  varying vec3 vColor;
  varying float vAlpha;
  varying float vSpriteIndex;
  varying float vCursorGlow;
  varying float vRotation;

  void main() {
    if (vAlpha <= 0.01) discard;

    // Rotate UV within sprite cell
    vec2 centered = gl_PointCoord - 0.5;
    float c = cos(vRotation);
    float s = sin(vRotation);
    vec2 rotated = vec2(centered.x * c - centered.y * s, centered.x * s + centered.y * c) + 0.5;
    if (rotated.x < 0.0 || rotated.x > 1.0 || rotated.y < 0.0 || rotated.y > 1.0) discard;

    // 4x2 atlas lookup
    float idx = floor(vSpriteIndex + 0.5);
    float col = mod(idx, 4.0);
    float row = floor(idx / 4.0);
    vec2 uv = vec2((col + rotated.x) / 4.0, 1.0 - (row + 1.0 - rotated.y) / 2.0);

    vec4 tex = texture2D(uAtlas, uv);
    if (tex.a < 0.06) discard;

    vec3 glowTint = mix(vColor, vec3(0.98, 0.96, 0.9), vCursorGlow * 0.55);
    vec3 finalColor = tex.rgb * glowTint * (1.0 + vCursorGlow * 0.9);

    gl_FragColor = vec4(finalColor, tex.a * vAlpha);
  }
`;

const DUST_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uCameraZ;
  uniform float uLoopLength;
  uniform float uHalfLoop;
  uniform float uPixelRatio;
  uniform vec2 uMouseNdc;
  uniform float uAspect;
  uniform float uHoverMix;

  attribute float aSize;
  attribute float aPhase;

  varying float vAlpha;

  void main() {
    float dz = mod(position.z - uCameraZ + uHalfLoop, uLoopLength) - uHalfLoop;
    vec3 pos = vec3(position.x, position.y, uCameraZ + dz);

    pos.x += sin(uTime * 0.45 + aPhase) * 1.2;
    pos.y += mod(uTime * 0.28 + aPhase * 3.0, 6.0) - 3.0;
    pos.y += uHoverMix * 1.8;

    vec4 mvPos = modelViewMatrix * vec4(pos, 1.0);
    float dist = max(-mvPos.z, 0.1);

    vec4 proj = projectionMatrix * mvPos;
    vec2 ndc = proj.xy / max(proj.w, 0.0001);
    vec2 diff = ndc - uMouseNdc;
    diff.x *= uAspect;
    float mDist = length(diff);
    float push = smoothstep(0.32, 0.0, mDist);
    vec2 dir = mDist > 0.0001 ? diff / mDist : vec2(0.0);
    proj.xy += vec2(dir.x / max(uAspect, 0.1), dir.y) * push * push * 0.2 * proj.w;

    float twinkle = 0.5 + 0.5 * sin(uTime * 2.1 + aPhase * 5.0);
    float fade = smoothstep(1.0, 5.0, dist) * (1.0 - smoothstep(65.0, 120.0, dist));
    vAlpha = fade * twinkle * (0.65 + uHoverMix * 0.3);

    gl_PointSize = clamp((aSize * uPixelRatio * 145.0) / dist, 1.0, 20.0 * uPixelRatio);
    gl_Position = proj;
  }
`;

const DUST_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uDustTex;
  varying float vAlpha;

  void main() {
    vec4 tex = texture2D(uDustTex, gl_PointCoord);
    if (tex.a * vAlpha < 0.03) discard;
    gl_FragColor = vec4(tex.rgb, tex.a * vAlpha);
  }
`;

const STAR_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uCameraZ;
  uniform float uLoopLength;
  uniform float uHalfLoop;
  uniform float uPixelRatio;

  attribute float aSize;
  attribute float aPhase;
  attribute vec3 aColor;

  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    float dz = mod(position.z - uCameraZ + uHalfLoop, uLoopLength) - uHalfLoop;
    vec3 pos = vec3(position.x, position.y, uCameraZ + dz);

    vec4 mvPos = modelViewMatrix * vec4(pos, 1.0);
    float dist = max(-mvPos.z, 0.1);

    float twinkle = 0.55 + 0.45 * sin(uTime * 1.8 + aPhase * 7.0);
    float fade = smoothstep(12.0, 32.0, dist) * (1.0 - smoothstep(105.0, 155.0, dist));

    vColor = aColor;
    vAlpha = fade * twinkle * 0.92;

    gl_PointSize = clamp(aSize * uPixelRatio, 1.2, 4.5 * uPixelRatio);
    gl_Position = projectionMatrix * mvPos;
  }
`;

const STAR_FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    float d = length(gl_PointCoord - 0.5) * 2.0;
    if (d > 1.0) discard;
    // Razor-sharp anti-aliased star disc with bright pinpoint core
    float edge = 1.0 - smoothstep(0.45, 0.95, d);
    float core = 1.0 - smoothstep(0.0, 0.45, d);
    vec3 col = mix(vColor, vec3(1.0), core * 0.75);
    gl_FragColor = vec4(col, edge * vAlpha);
  }
`;

export default function NightValleyBackground() {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const registerController = useRegisterValleyController();

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        powerPreference: 'high-performance',
        alpha: false,
      });
    } catch {
      return;
    }

    const getTargetDpr = () => Math.min(Math.max(window.devicePixelRatio || 1, 2), 3);

    const width = container.clientWidth || window.innerWidth;
    const height = container.clientHeight || window.innerHeight;
    const dpr = getTargetDpr();

    renderer.setPixelRatio(dpr);
    renderer.setSize(width, height);
    renderer.setClearColor(0x020308, 1);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x020308);

    const camera = new THREE.PerspectiveCamera(56, width / height, 0.1, 180);

    // 1. High-Definition Botanical Flowers + Leaves Point Cloud
    const flowerCount = 7200;
    const leafCount = 3400;
    const totalPoints = flowerCount + leafCount;

    const positions = new Float32Array(totalPoints * 3);
    const colors = new Float32Array(totalPoints * 3);
    const sizes = new Float32Array(totalPoints);
    const phases = new Float32Array(totalPoints);
    const spriteIndices = new Float32Array(totalPoints);
    const isLeaf = new Float32Array(totalPoints);
    const disperses = new Float32Array(totalPoints * 3);

    const flowerPalette = [
      new THREE.Color('#f5efe2'), // warm moonlit cream
      new THREE.Color('#c4b5fd'), // soft twilight lavender
      new THREE.Color('#67e8f9'), // nocturnal cyan
      new THREE.Color('#a78bfa'), // violet glow
      new THREE.Color('#fbcfe8'), // pale rose
      new THREE.Color('#5eead4'), // bioluminescent mint
    ];

    const leafPalette = [
      new THREE.Color('#0f524c'),
      new THREE.Color('#134e4a'),
      new THREE.Color('#1a3a44'),
      new THREE.Color('#1e6b62'),
    ];

    for (let i = 0; i < totalPoints; i++) {
      const leaf = i >= flowerCount;
      const z = Math.random() * LOOP_LENGTH;
      const centerX = getValleyCenterX(z);

      // Spread across valley floor and steepening ridges
      const sideBias = (Math.random() - 0.5) * 2;
      const lateral =
        Math.sign(sideBias) * Math.pow(Math.abs(sideBias), 0.78) * 56 + (Math.random() - 0.5) * 5;
      const x = centerX + lateral;
      const y = getValleyHeight(x, z) + (leaf ? 0.15 : 0.35 + Math.random() * 0.75);

      const i3 = i * 3;
      positions[i3] = x;
      positions[i3 + 1] = y;
      positions[i3 + 2] = z;

      const palette = leaf ? leafPalette : flowerPalette;
      const col = palette[Math.floor(Math.random() * palette.length)];
      colors[i3] = col.r;
      colors[i3 + 1] = col.g;
      colors[i3 + 2] = col.b;

      sizes[i] = leaf ? 0.65 + Math.random() * 0.9 : 0.42 + Math.random() * 0.95;
      phases[i] = Math.random() * TWO_PI;
      spriteIndices[i] = leaf
        ? 6 + Math.floor(Math.random() * 2)
        : Math.floor(Math.random() * 6);
      isLeaf[i] = leaf ? 1.0 : 0.0;

      // Random outward vector for hover transition dispersion
      const theta = Math.random() * TWO_PI;
      const phi = Math.acos(2 * Math.random() - 1);
      disperses[i3] = Math.sin(phi) * Math.cos(theta);
      disperses[i3 + 1] = Math.abs(Math.cos(phi)) + 0.25;
      disperses[i3 + 2] = Math.sin(phi) * Math.sin(theta);
    }

    const valleyGeometry = new THREE.BufferGeometry();
    valleyGeometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    valleyGeometry.setAttribute('aColor', new THREE.BufferAttribute(colors, 3));
    valleyGeometry.setAttribute('aSize', new THREE.BufferAttribute(sizes, 1));
    valleyGeometry.setAttribute('aPhase', new THREE.BufferAttribute(phases, 1));
    valleyGeometry.setAttribute('aSpriteIndex', new THREE.BufferAttribute(spriteIndices, 1));
    valleyGeometry.setAttribute('aIsLeaf', new THREE.BufferAttribute(isLeaf, 1));
    valleyGeometry.setAttribute('aDisperse', new THREE.BufferAttribute(disperses, 3));
    valleyGeometry.boundingSphere = new THREE.Sphere(new THREE.Vector3(), 10000);

    const atlasTexture = createBotanicalAtlas(renderer.capabilities.getMaxAnisotropy());
    const valleyUniforms = {
      uTime: { value: 0 },
      uCameraZ: { value: 0 },
      uLoopLength: { value: LOOP_LENGTH },
      uHalfLoop: { value: HALF_LOOP },
      uPixelRatio: { value: dpr },
      uMouseNdc: { value: new THREE.Vector2(-99, -99) },
      uAspect: { value: width / height },
      uHoverMix: { value: 0 },
      uAtlas: { value: atlasTexture },
    };

    const valleyMaterial = new THREE.ShaderMaterial({
      uniforms: valleyUniforms,
      vertexShader: VALLEY_VERTEX_SHADER,
      fragmentShader: VALLEY_FRAGMENT_SHADER,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });

    const valleyPoints = new THREE.Points(valleyGeometry, valleyMaterial);
    valleyPoints.frustumCulled = false;
    scene.add(valleyPoints);

    // 2. Crisp Pinpoint Night Pollen / Luminous Motes
    const dustCount = 550;
    const dustPositions = new Float32Array(dustCount * 3);
    const dustSizes = new Float32Array(dustCount);
    const dustPhases = new Float32Array(dustCount);

    for (let i = 0; i < dustCount; i++) {
      const z = Math.random() * LOOP_LENGTH;
      const x = getValleyCenterX(z) + (Math.random() - 0.5) * 44;
      const y = getValleyHeight(x, z) + 0.8 + Math.random() * 14;
      dustPositions[i * 3] = x;
      dustPositions[i * 3 + 1] = y;
      dustPositions[i * 3 + 2] = z;
      dustSizes[i] = 0.22 + Math.random() * 0.4;
      dustPhases[i] = Math.random() * TWO_PI;
    }

    const dustGeometry = new THREE.BufferGeometry();
    dustGeometry.setAttribute('position', new THREE.BufferAttribute(dustPositions, 3));
    dustGeometry.setAttribute('aSize', new THREE.BufferAttribute(dustSizes, 1));
    dustGeometry.setAttribute('aPhase', new THREE.BufferAttribute(dustPhases, 1));
    dustGeometry.boundingSphere = new THREE.Sphere(new THREE.Vector3(), 10000);

    const dustTexture = createDustTexture();
    const dustUniforms = {
      uTime: { value: 0 },
      uCameraZ: { value: 0 },
      uLoopLength: { value: LOOP_LENGTH },
      uHalfLoop: { value: HALF_LOOP },
      uPixelRatio: { value: dpr },
      uMouseNdc: valleyUniforms.uMouseNdc,
      uAspect: valleyUniforms.uAspect,
      uHoverMix: valleyUniforms.uHoverMix,
      uDustTex: { value: dustTexture },
    };

    const dustMaterial = new THREE.ShaderMaterial({
      uniforms: dustUniforms,
      vertexShader: DUST_VERTEX_SHADER,
      fragmentShader: DUST_FRAGMENT_SHADER,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });

    const dustPoints = new THREE.Points(dustGeometry, dustMaterial);
    dustPoints.frustumCulled = false;
    scene.add(dustPoints);

    // 3. Crystal-Clear High-Altitude Starfield (Zero atmospheric blur or fog streaks)
    const starCount = 1200;
    const starPositions = new Float32Array(starCount * 3);
    const starSizes = new Float32Array(starCount);
    const starPhases = new Float32Array(starCount);
    const starColors = new Float32Array(starCount * 3);

    const starPalette = [
      new THREE.Color('#ffffff'),
      new THREE.Color('#e0f2fe'),
      new THREE.Color('#c4b5fd'),
      new THREE.Color('#a5f3fc'),
    ];

    for (let i = 0; i < starCount; i++) {
      const z = Math.random() * LOOP_LENGTH;
      const x = getValleyCenterX(z) + (Math.random() - 0.5) * 140;
      const y = 18 + Math.random() * 48;
      starPositions[i * 3] = x;
      starPositions[i * 3 + 1] = y;
      starPositions[i * 3 + 2] = z;
      starSizes[i] = 1.0 + Math.random() * 1.8;
      starPhases[i] = Math.random() * TWO_PI;

      const sCol = starPalette[Math.floor(Math.random() * starPalette.length)];
      starColors[i * 3] = sCol.r;
      starColors[i * 3 + 1] = sCol.g;
      starColors[i * 3 + 2] = sCol.b;
    }

    const starGeometry = new THREE.BufferGeometry();
    starGeometry.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    starGeometry.setAttribute('aSize', new THREE.BufferAttribute(starSizes, 1));
    starGeometry.setAttribute('aPhase', new THREE.BufferAttribute(starPhases, 1));
    starGeometry.setAttribute('aColor', new THREE.BufferAttribute(starColors, 3));
    starGeometry.boundingSphere = new THREE.Sphere(new THREE.Vector3(), 10000);

    const starUniforms = {
      uTime: { value: 0 },
      uCameraZ: { value: 0 },
      uLoopLength: { value: LOOP_LENGTH },
      uHalfLoop: { value: HALF_LOOP },
      uPixelRatio: { value: dpr },
    };

    const starMaterial = new THREE.ShaderMaterial({
      uniforms: starUniforms,
      vertexShader: STAR_VERTEX_SHADER,
      fragmentShader: STAR_FRAGMENT_SHADER,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });

    const starPoints = new THREE.Points(starGeometry, starMaterial);
    starPoints.frustumCulled = false;
    scene.add(starPoints);

    // Virtual scroller + mouse + hover transition state
    let pathZ = 0;
    let scrollVelocity = 0;
    let lastScrollY = window.scrollY || 0;
    let lastTouchY: number | null = null;
    let hoverTarget = 0;
    let hoverMix = 0;

    const targetMouse = new THREE.Vector2(0, 0);
    const smoothMouse = new THREE.Vector2(0, 0);
    let mouseActive = false;

    const handlePointerMove = (e: PointerEvent) => {
      const nx = (e.clientX / Math.max(window.innerWidth, 1)) * 2 - 1;
      const ny = -((e.clientY / Math.max(window.innerHeight, 1)) * 2 - 1);
      targetMouse.set(nx, ny);
      mouseActive = true;
    };

    const handlePointerLeave = () => {
      mouseActive = false;
    };

    const handleWheel = (e: WheelEvent) => {
      scrollVelocity += e.deltaY * 0.016;
    };

    const handleWindowScroll = () => {
      const currentY = window.scrollY || 0;
      const dy = currentY - lastScrollY;
      lastScrollY = currentY;
      scrollVelocity += dy * 0.035;
    };

    const handleTouchStart = (e: TouchEvent) => {
      if (e.touches.length > 0) {
        lastTouchY = e.touches[0].clientY;
      }
    };

    const handleTouchMove = (e: TouchEvent) => {
      if (e.touches.length > 0 && lastTouchY !== null) {
        const currentY = e.touches[0].clientY;
        const dy = lastTouchY - currentY;
        lastTouchY = currentY;
        scrollVelocity += dy * 0.055;
      }
    };

    const handleTouchEnd = () => {
      lastTouchY = null;
    };

    const handleResize = () => {
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      const ratio = getTargetDpr();

      camera.aspect = w / h;
      camera.updateProjectionMatrix();

      renderer.setPixelRatio(ratio);
      renderer.setSize(w, h);

      valleyUniforms.uAspect.value = w / h;
      valleyUniforms.uPixelRatio.value = ratio;
      dustUniforms.uPixelRatio.value = ratio;
      starUniforms.uPixelRatio.value = ratio;
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('mouseleave', handlePointerLeave);
    window.addEventListener('wheel', handleWheel, { passive: true });
    window.addEventListener('scroll', handleWindowScroll, { passive: true });
    window.addEventListener('touchstart', handleTouchStart, { passive: true });
    window.addEventListener('touchmove', handleTouchMove, { passive: true });
    window.addEventListener('touchend', handleTouchEnd, { passive: true });
    window.addEventListener('resize', handleResize, { passive: true });

    registerController?.({
      startHoverTransition: () => {
        hoverTarget = 1;
      },
      stopHoverTransition: () => {
        hoverTarget = 0;
      },
    });

    const camPos = new THREE.Vector3();
    const camLook = new THREE.Vector3();
    const clock = new THREE.Clock();
    let frameId = 0;

    const animate = () => {
      const dt = Math.min(clock.getDelta(), 0.05);
      const elapsed = clock.elapsedTime;

      hoverMix += (hoverTarget - hoverMix) * Math.min(1, dt * 3.8);

      scrollVelocity *= Math.pow(0.06, dt);
      const idleDrift = prefersReducedMotion ? 0.3 : 2.8;
      const effectiveSpeed = (idleDrift + scrollVelocity) * (1.0 - hoverMix * 0.92);
      pathZ += effectiveSpeed * dt;

      if (mouseActive) {
        smoothMouse.lerp(targetMouse, Math.min(1, dt * 7.5));
        valleyUniforms.uMouseNdc.value.copy(smoothMouse);
      } else {
        smoothMouse.lerp(new THREE.Vector2(0, 0), Math.min(1, dt * 2.5));
        valleyUniforms.uMouseNdc.value.set(-99, -99);
      }

      getCameraPose(pathZ, camPos, camLook);
      camera.position.copy(camPos);

      camLook.x += smoothMouse.x * 2.1;
      camLook.y += smoothMouse.y * 1.15;
      camera.lookAt(camLook);

      valleyUniforms.uTime.value = elapsed;
      valleyUniforms.uCameraZ.value = pathZ;
      valleyUniforms.uHoverMix.value = hoverMix;

      dustUniforms.uTime.value = elapsed;
      dustUniforms.uCameraZ.value = pathZ;

      starUniforms.uTime.value = elapsed;
      starUniforms.uCameraZ.value = pathZ;

      renderer.render(scene, camera);

      if (!prefersReducedMotion) {
        frameId = requestAnimationFrame(animate);
      }
    };

    animate();

    return () => {
      cancelAnimationFrame(frameId);
      registerController?.(null);

      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
      window.removeEventListener('wheel', handleWheel);
      window.removeEventListener('scroll', handleWindowScroll);
      window.removeEventListener('touchstart', handleTouchStart);
      window.removeEventListener('touchmove', handleTouchMove);
      window.removeEventListener('touchend', handleTouchEnd);
      window.removeEventListener('resize', handleResize);

      valleyGeometry.dispose();
      valleyMaterial.dispose();
      atlasTexture.dispose();

      dustGeometry.dispose();
      dustMaterial.dispose();
      dustTexture.dispose();

      starGeometry.dispose();
      starMaterial.dispose();

      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [registerController]);

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 pointer-events-none z-0"
      aria-hidden="true"
    />
  );
}
