import * as THREE from 'three';

/**
 * Lightweight continental landmass approximation (lat/lon in degrees)
 * so the upper-left 3D dotted globe displays recognizable continents
 * in luminous violet/magenta/gold dots without external texture assets.
 */
function isContinent(lat: number, lon: number): boolean {
  const inBox = (minLat: number, maxLat: number, minLon: number, maxLon: number) =>
    lat >= minLat && lat <= maxLat && lon >= minLon && lon <= maxLon;

  const inEllipse = (cLat: number, cLon: number, rLat: number, rLon: number) => {
    const dLat = (lat - cLat) / rLat;
    const dLon = (lon - cLon) / rLon;
    return dLat * dLat + dLon * dLon <= 1;
  };

  if (
    inEllipse(48, -105, 18, 32) ||
    inEllipse(60, -135, 10, 22) ||
    inEllipse(23, -101, 10, 10) ||
    inEllipse(68, -42, 9, 14)
  ) {
    return !inBox(24, 30, -97, -84);
  }

  if (inEllipse(-12, -60, 19, 16) || inEllipse(-36, -66, 17, 7)) {
    return true;
  }

  if (inEllipse(50, 14, 13, 22) || inEllipse(63, 18, 8, 12)) {
    return true;
  }

  if (inEllipse(16, 14, 17, 24) || inEllipse(-12, 24, 21, 14)) {
    return !(lat > 10 && lon > 44 && lat < 26);
  }

  if (
    inEllipse(48, 86, 22, 46) ||
    inEllipse(24, 78, 13, 12) ||
    inEllipse(24, 46, 10, 12) ||
    inEllipse(16, 103, 10, 9) ||
    inEllipse(36, 138, 7, 5)
  ) {
    return true;
  }

  if (inEllipse(-25, 134, 12, 18)) {
    return true;
  }

  if (lat < -70) {
    return true;
  }

  return false;
}

function latLonToVec3(latDeg: number, lonDeg: number, radius: number): THREE.Vector3 {
  const phi = (90 - latDeg) * (Math.PI / 180);
  const theta = (lonDeg + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

export interface DigitalGlobeHandle {
  group: THREE.Group;
  updatePlacement: (width: number, height: number, scrollY: number) => void;
  update: (
    dt: number,
    elapsed: number,
    mouseDeltaX: number,
    mouseDeltaY: number
  ) => void;
  dispose: () => void;
}

/**
 * Builds the interactive, partially transparent 3D dotted digital globe:
 * - Target rotation: ~53s per revolution (within 45-60s range)
 * - Purple luminous geographic dots + subtle gold orbital ring & travelling pulse
 * - Network pulses between geographic nodes
 * - Gentle glow fluctuation and subtle mouse-based tilt returning smoothly to idle
 */
export function createDigitalGlobe(isMobile: boolean): DigitalGlobeHandle {
  const group = new THREE.Group();
  const radius = isMobile ? 2.65 : 3.85;

  const baseTiltX = 0.2;
  const baseTiltZ = 0.24;
  group.rotation.x = baseTiltX;
  group.rotation.z = baseTiltZ;

  // Inner spinning sphere group so axial tilt remains stable
  const spinGroup = new THREE.Group();
  group.add(spinGroup);

  const sampleCount = isMobile ? 3400 : 7800;
  const globePts: number[] = [];
  const globeCols: number[] = [];

  const colViolet = new THREE.Color('#9747FF');
  const colSoftViolet = new THREE.Color('#B975FF');
  const colMagenta = new THREE.Color('#EF00FF');
  const colGold = new THREE.Color('#FFD447');
  const colOcean = new THREE.Color('#2B0D45');

  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < sampleCount; i++) {
    const y = 1 - (i / (sampleCount - 1)) * 2;
    const r = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = goldenAngle * i;
    const x = Math.cos(theta) * r;
    const z = Math.sin(theta) * r;

    const lat = Math.asin(y) * (180 / Math.PI);
    const lon = Math.atan2(z, x) * (180 / Math.PI);
    const land = isContinent(lat, lon);

    if (!land && i % 8 !== 0) continue;

    globePts.push(x * radius, y * radius, z * radius);

    if (land) {
      const rand = ((i * 9301 + 49297) % 233280) / 233280;
      const c =
        rand > 0.968
          ? colGold
          : rand > 0.72
          ? colMagenta
          : rand > 0.36
          ? colSoftViolet
          : colViolet;
      globeCols.push(c.r, c.g, c.b);
    } else {
      globeCols.push(colOcean.r, colOcean.g, colOcean.b);
    }
  }

  const globeGeo = new THREE.BufferGeometry();
  globeGeo.setAttribute('position', new THREE.Float32BufferAttribute(globePts, 3));
  globeGeo.setAttribute('color', new THREE.Float32BufferAttribute(globeCols, 3));

  const globeMat = new THREE.PointsMaterial({
    size: isMobile ? 0.08 : 0.088,
    vertexColors: true,
    transparent: true,
    opacity: 0.78,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const globePoints = new THREE.Points(globeGeo, globeMat);
  spinGroup.add(globePoints);

  // Semi-transparent core to give authentic 3D occlusion without obscuring background
  const coreGeo = new THREE.SphereGeometry(radius * 0.96, 32, 24);
  const coreMat = new THREE.MeshBasicMaterial({
    color: 0x08030f,
    transparent: true,
    opacity: 0.68,
  });
  spinGroup.add(new THREE.Mesh(coreGeo, coreMat));

  // Faint meridian wireframe lattice
  const wireGeo = new THREE.SphereGeometry(radius * 1.005, 22, 14);
  const wireMat = new THREE.MeshBasicMaterial({
    color: 0x9747ff,
    wireframe: true,
    transparent: true,
    opacity: 0.09,
  });
  spinGroup.add(new THREE.Mesh(wireGeo, wireMat));

  // Tilted Golden Orbital Line & Travelling Gold Orbital Pulse
  const orbitRadius = radius * 1.18;
  const orbitPivot = new THREE.Group();
  orbitPivot.rotation.x = 0.42;
  orbitPivot.rotation.z = -0.28;
  group.add(orbitPivot);

  const orbitCurvePts: THREE.Vector3[] = [];
  const orbitSegments = 96;
  for (let i = 0; i <= orbitSegments; i++) {
    const a = (i / orbitSegments) * Math.PI * 2;
    orbitCurvePts.push(new THREE.Vector3(Math.cos(a) * orbitRadius, 0, Math.sin(a) * orbitRadius));
  }
  const goldOrbitGeo = new THREE.BufferGeometry().setFromPoints(orbitCurvePts);
  const goldOrbitMat = new THREE.LineBasicMaterial({
    color: 0xffd447,
    transparent: true,
    opacity: 0.42,
  });
  orbitPivot.add(new THREE.Line(goldOrbitGeo, goldOrbitMat));

  const orbitSatelliteGeo = new THREE.SphereGeometry(0.075, 10, 10);
  const orbitSatelliteMat = new THREE.MeshBasicMaterial({
    color: 0xffd447,
    transparent: true,
    opacity: 0.95,
  });
  const orbitSatellite = new THREE.Mesh(orbitSatelliteGeo, orbitSatelliteMat);
  orbitPivot.add(orbitSatellite);

  // Subtle Network Pulses Between Geographic Locations
  interface ArcPulse {
    mesh: THREE.Mesh;
    curve: THREE.QuadraticBezierCurve3;
    offset: number;
    speed: number;
    lineMat: THREE.LineBasicMaterial;
  }

  const arcPulses: ArcPulse[] = [];
  const arcPairs: [number, number, number, number][] = [
    [40, -75, 51, 0],     // North America -> Europe
    [51, 10, 13, 80],     // Europe -> India
    [13, 80, 35, 139],    // India -> Japan
    [-23, -46, 30, 31],   // South America -> North Africa
  ];

  const pulseGeo = new THREE.SphereGeometry(0.055, 8, 8);
  const disposableGeos: THREE.BufferGeometry[] = [
    globeGeo,
    coreGeo,
    wireGeo,
    goldOrbitGeo,
    orbitSatelliteGeo,
    pulseGeo,
  ];
  const disposableMats: THREE.Material[] = [
    globeMat,
    coreMat,
    wireMat,
    goldOrbitMat,
    orbitSatelliteMat,
  ];

  arcPairs.forEach(([la1, lo1, la2, lo2], idx) => {
    const start = latLonToVec3(la1, lo1, radius * 1.01);
    const end = latLonToVec3(la2, lo2, radius * 1.01);
    const mid = start
      .clone()
      .add(end)
      .multiplyScalar(0.5)
      .normalize()
      .multiplyScalar(radius * 1.28);

    const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
    const arcGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(36));
    const arcMat = new THREE.LineBasicMaterial({
      color: idx % 2 === 0 ? 0xef00ff : 0xffd447,
      transparent: true,
      opacity: 0.28,
    });
    spinGroup.add(new THREE.Line(arcGeo, arcMat));
    disposableGeos.push(arcGeo);
    disposableMats.push(arcMat);

    const pulseMat = new THREE.MeshBasicMaterial({
      color: idx % 2 === 0 ? 0xffd447 : 0xef00ff,
      transparent: true,
      opacity: 0.9,
    });
    disposableMats.push(pulseMat);
    const pulseMesh = new THREE.Mesh(pulseGeo, pulseMat);
    spinGroup.add(pulseMesh);

    arcPulses.push({
      mesh: pulseMesh,
      curve,
      offset: idx * 0.25,
      speed: 0.18 + idx * 0.03,
      lineMat: arcMat,
    });
  });

  // Mouse interaction offsets that decay smoothly back to idle
  let mouseOffsetX = 0;
  let mouseOffsetY = 0;

  // Target rotation speed: 2 * PI / 53s ≈ 0.1185 rad/s (within 45-60s per revolution)
  const baseRotationSpeed = (Math.PI * 2) / 53;

  const updatePlacement = (width: number, height: number, scrollY: number) => {
    const aspect = width / Math.max(height, 1);
    // Keep globe in the upper-left corner so it stays decorative and never crowds hero headings
    const leftOffset = aspect < 0.9 ? -3.6 : -9.4 * Math.min(aspect / 1.77, 1.15);
    const topOffset = aspect < 0.9 ? 5.9 : 4.55;
    const scrollDrift = Math.min(scrollY * 0.007, 6.2);
    group.position.set(leftOffset, topOffset + scrollDrift, -3.2);
  };

  const update = (
    dt: number,
    elapsed: number,
    mouseDeltaX: number,
    mouseDeltaY: number
  ) => {
    // Continuous slow Y-axis rotation (45-60s per full revolution)
    spinGroup.rotation.y += dt * baseRotationSpeed;

    // Gentle glow fluctuation
    globeMat.opacity = 0.72 + Math.sin(elapsed * 1.25) * 0.08;
    goldOrbitMat.opacity = 0.34 + Math.sin(elapsed * 1.6 + 0.8) * 0.12;

    // Very small mouse-based rotation adjustments, smoothly decaying back to idle
    const targetOffsetY = THREE.MathUtils.clamp(mouseDeltaX * 0.075, -0.075, 0.075);
    const targetOffsetX = THREE.MathUtils.clamp(mouseDeltaY * 0.055, -0.055, 0.055);
    mouseOffsetY = THREE.MathUtils.lerp(mouseOffsetY, targetOffsetY, Math.min(1, dt * 3.5));
    mouseOffsetX = THREE.MathUtils.lerp(mouseOffsetX, targetOffsetX, Math.min(1, dt * 3.5));

    group.rotation.x = baseTiltX + mouseOffsetX;
    group.rotation.z = baseTiltZ - mouseOffsetY * 0.5;
    group.rotation.y = mouseOffsetY;

    // Gold orbital satellite travelling smoothly around the golden ring
    const orbitAngle = elapsed * 0.42;
    orbitSatellite.position.set(
      Math.cos(orbitAngle) * orbitRadius,
      0,
      Math.sin(orbitAngle) * orbitRadius
    );

    // Network pulses between geographic nodes
    for (let i = 0; i < arcPulses.length; i++) {
      const pulse = arcPulses[i];
      const t = (elapsed * pulse.speed + pulse.offset) % 1;
      pulse.mesh.position.copy(pulse.curve.getPointAt(t));
      pulse.lineMat.opacity = 0.22 + Math.sin(elapsed * 1.5 + i) * 0.08;
    }
  };

  const dispose = () => {
    disposableGeos.forEach((g) => g.dispose());
    disposableMats.forEach((m) => m.dispose());
  };

  return { group, updatePlacement, update, dispose };
}
