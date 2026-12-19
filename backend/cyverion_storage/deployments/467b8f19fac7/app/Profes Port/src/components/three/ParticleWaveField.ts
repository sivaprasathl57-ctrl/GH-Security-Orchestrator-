import * as THREE from 'three';

const WAVE_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uPixelRatio;
  uniform vec2 uMouse;
  uniform float uScroll;

  attribute float aPhase;
  attribute float aLayer;
  attribute vec3 aColor;
  attribute float aSize;

  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    vec3 pos = position;

    // Smooth layered sine-wave undulation
    float wave1 = sin(pos.x * 0.24 + uTime * 0.52 + aLayer * 1.55) * 1.55;
    float wave2 = cos(pos.z * 0.32 - uTime * 0.40 + pos.x * 0.11) * 1.05;
    float wave3 = sin((pos.x + pos.z) * 0.16 + uTime * 0.30) * 0.70;

    pos.y += wave1 + wave2 + wave3;

    // Differentiated parallax depth across scroll & cursor
    float depthFactor = 0.35 + aLayer * 0.9;
    pos.y += uScroll * depthFactor * 0.0022;
    pos.x += uMouse.x * (0.95 + aLayer * 0.65);
    pos.y += uMouse.y * (0.55 + aLayer * 0.40);

    vec4 mvPos = modelViewMatrix * vec4(pos, 1.0);
    float dist = max(-mvPos.z, 0.5);

    float crest = smoothstep(-0.8, 2.5, wave1 + wave2);
    float pulse = 0.68 + 0.32 * sin(uTime * 1.45 + aPhase + pos.x * 0.24);

    float edgeFade = smoothstep(-28.0, -18.0, pos.x) * (1.0 - smoothstep(18.0, 29.0, pos.x));
    float depthFade = smoothstep(55.0, 14.0, dist);

    vColor = mix(aColor, vec3(1.0, 0.831, 0.278), crest * 0.24);
    vAlpha = (0.30 + crest * 0.52) * pulse * edgeFade * depthFade;

    gl_PointSize = clamp((aSize * (1.0 + crest * 0.48) * uPixelRatio * 46.0) / dist, 1.4, 7.0 * uPixelRatio);
    gl_Position = projectionMatrix * mvPos;
  }
`;

const WAVE_FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    float d = length(gl_PointCoord - 0.5) * 2.0;
    if (d > 1.0) discard;
    // Soft bloom core + restrained atmospheric halo
    float core = 1.0 - smoothstep(0.12, 0.72, d);
    float halo = exp(-d * d * 2.6) * 0.45;
    gl_FragColor = vec4(vColor, (core * 0.82 + halo) * vAlpha);
  }
`;

const SPARK_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uPixelRatio;
  uniform vec2 uMouse;
  uniform float uScroll;

  attribute float aSpeed;
  attribute float aPhase;
  attribute vec3 aColor;
  attribute float aSize;
  attribute float aLayer;

  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    vec3 pos = position;
    float t = uTime * aSpeed + aPhase;

    pos.x = mod(pos.x + t * 2.0 + 26.0, 52.0) - 26.0;
    pos.y += sin(pos.x * 0.24 + uTime * 0.52) * 1.55 + cos(pos.z * 0.32 - uTime * 0.40 + pos.x * 0.11) * 1.05;
    pos.y += sin(t * 1.65) * 0.42;
    pos.y += uScroll * (0.4 + aLayer * 0.85) * 0.0022;
    pos.x += uMouse.x * 1.25;
    pos.y += uMouse.y * 0.75;

    vec4 mvPos = modelViewMatrix * vec4(pos, 1.0);
    float dist = max(-mvPos.z, 0.5);

    vColor = aColor;
    vAlpha = (0.45 + 0.5 * sin(t * 2.9)) * smoothstep(55.0, 10.0, dist);

    gl_PointSize = clamp((aSize * uPixelRatio * 64.0) / dist, 2.0, 10.5 * uPixelRatio);
    gl_Position = projectionMatrix * mvPos;
  }
`;

const SPARK_FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    float d = length(gl_PointCoord - 0.5) * 2.0;
    if (d > 1.0) discard;
    float glow = exp(-d * d * 3.4);
    vec3 col = mix(vColor, vec3(1.0), glow * 0.55);
    gl_FragColor = vec4(col, glow * vAlpha);
  }
`;

export interface ParticleWaveFieldHandle {
  group: THREE.Group;
  update: (
    elapsed: number,
    mouseX: number,
    mouseY: number,
    scrollY: number
  ) => void;
  setPixelRatio: (ratio: number) => void;
  dispose: () => void;
}

/**
 * Reusable layered Three.js dotted particle-wave field:
 * - Multi-depth sine-wave particle ribbons (#9747FF, #EF00FF, #FFD447)
 * - Slowly drifting neon-purple & gold path sparks
 * - Mouse-responsive parallax & scroll-depth parallax
 * - Soft bloom shader without excessive brightness
 */
export function createParticleWaveField(
  isMobile: boolean,
  dpr: number
): ParticleWaveFieldHandle {
  const group = new THREE.Group();

  const colsX = isMobile ? 76 : 162;
  const rowsZ = isMobile ? 24 : 44;
  const totalWavePts = colsX * rowsZ;

  const wavePositions = new Float32Array(totalWavePts * 3);
  const waveColors = new Float32Array(totalWavePts * 3);
  const wavePhases = new Float32Array(totalWavePts);
  const waveLayers = new Float32Array(totalWavePts);
  const waveSizes = new Float32Array(totalWavePts);

  const palette = [
    new THREE.Color('#9747FF'),
    new THREE.Color('#EF00FF'),
    new THREE.Color('#B975FF'),
    new THREE.Color('#5E1B9E'),
    new THREE.Color('#FFD447'),
  ];

  let ptr = 0;
  for (let iz = 0; iz < rowsZ; iz++) {
    const zFrac = iz / (rowsZ - 1);
    const z = -13 + zFrac * 19;
    for (let ix = 0; ix < colsX; ix++) {
      const xFrac = ix / (colsX - 1);
      const x = -27 + xFrac * 54;

      const wingLift = Math.pow(Math.abs(x) / 20, 1.55) * 3.1;
      const baseY = -4.7 + wingLift - zFrac * 2.2;

      wavePositions[ptr * 3] = x;
      wavePositions[ptr * 3 + 1] = baseY;
      wavePositions[ptr * 3 + 2] = z;

      const cIdx = (ix + iz) % 14 === 0 ? 4 : Math.floor(((xFrac + zFrac) * 2.5) % 4);
      const col = palette[cIdx];
      waveColors[ptr * 3] = col.r;
      waveColors[ptr * 3 + 1] = col.g;
      waveColors[ptr * 3 + 2] = col.b;

      wavePhases[ptr] = xFrac * Math.PI * 4 + zFrac * Math.PI * 2;
      waveLayers[ptr] = zFrac;
      waveSizes[ptr] = cIdx === 4 ? 1.5 : 1.0 + (iz % 3) * 0.2;
      ptr++;
    }
  }

  const waveGeo = new THREE.BufferGeometry();
  waveGeo.setAttribute('position', new THREE.BufferAttribute(wavePositions, 3));
  waveGeo.setAttribute('aColor', new THREE.BufferAttribute(waveColors, 3));
  waveGeo.setAttribute('aPhase', new THREE.BufferAttribute(wavePhases, 1));
  waveGeo.setAttribute('aLayer', new THREE.BufferAttribute(waveLayers, 1));
  waveGeo.setAttribute('aSize', new THREE.BufferAttribute(waveSizes, 1));

  const sharedUniforms = {
    uTime: { value: 0 },
    uPixelRatio: { value: dpr },
    uMouse: { value: new THREE.Vector2(0, 0) },
    uScroll: { value: 0 },
  };

  const waveMat = new THREE.ShaderMaterial({
    uniforms: sharedUniforms,
    vertexShader: WAVE_VERTEX_SHADER,
    fragmentShader: WAVE_FRAGMENT_SHADER,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });

  group.add(new THREE.Points(waveGeo, waveMat));

  // Drifting Neon-Purple & Subtle Gold Path Sparks
  const sparkCount = isMobile ? 48 : 120;
  const sparkPos = new Float32Array(sparkCount * 3);
  const sparkCol = new Float32Array(sparkCount * 3);
  const sparkSpeed = new Float32Array(sparkCount);
  const sparkPhase = new Float32Array(sparkCount);
  const sparkSize = new Float32Array(sparkCount);
  const sparkLayer = new Float32Array(sparkCount);

  const colGold = new THREE.Color('#FFD447');
  const colMagenta = new THREE.Color('#EF00FF');
  const colViolet = new THREE.Color('#9747FF');

  for (let i = 0; i < sparkCount; i++) {
    const x = (Math.random() - 0.5) * 50;
    const z = -10 + Math.random() * 16;
    const zFrac = (z + 12) / 18;
    const wingLift = Math.pow(Math.abs(x) / 20, 1.55) * 3.1;

    sparkPos[i * 3] = x;
    sparkPos[i * 3 + 1] = -4.2 + wingLift - zFrac * 2.2;
    sparkPos[i * 3 + 2] = z;

    const isGold = i % 3 === 0;
    const c = isGold ? colGold : i % 2 === 0 ? colMagenta : colViolet;
    sparkCol[i * 3] = c.r;
    sparkCol[i * 3 + 1] = c.g;
    sparkCol[i * 3 + 2] = c.b;

    sparkSpeed[i] = 0.22 + Math.random() * 0.4;
    sparkPhase[i] = Math.random() * Math.PI * 2;
    sparkSize[i] = isGold ? 1.75 : 1.45;
    sparkLayer[i] = zFrac;
  }

  const sparkGeo = new THREE.BufferGeometry();
  sparkGeo.setAttribute('position', new THREE.BufferAttribute(sparkPos, 3));
  sparkGeo.setAttribute('aColor', new THREE.BufferAttribute(sparkCol, 3));
  sparkGeo.setAttribute('aSpeed', new THREE.BufferAttribute(sparkSpeed, 1));
  sparkGeo.setAttribute('aPhase', new THREE.BufferAttribute(sparkPhase, 1));
  sparkGeo.setAttribute('aSize', new THREE.BufferAttribute(sparkSize, 1));
  sparkGeo.setAttribute('aLayer', new THREE.BufferAttribute(sparkLayer, 1));

  const sparkMat = new THREE.ShaderMaterial({
    uniforms: sharedUniforms,
    vertexShader: SPARK_VERTEX_SHADER,
    fragmentShader: SPARK_FRAGMENT_SHADER,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });

  group.add(new THREE.Points(sparkGeo, sparkMat));

  const update = (
    elapsed: number,
    mouseX: number,
    mouseY: number,
    scrollY: number
  ) => {
    sharedUniforms.uTime.value = elapsed;
    sharedUniforms.uMouse.value.set(mouseX, mouseY);
    sharedUniforms.uScroll.value = scrollY;
  };

  const setPixelRatio = (ratio: number) => {
    sharedUniforms.uPixelRatio.value = ratio;
  };

  const dispose = () => {
    waveGeo.dispose();
    waveMat.dispose();
    sparkGeo.dispose();
    sparkMat.dispose();
  };

  return { group, update, setPixelRatio, dispose };
}
