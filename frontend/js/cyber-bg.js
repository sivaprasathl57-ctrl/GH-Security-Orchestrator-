/**
 * CYVERION – High-Performance Cyber Motion Background Engine
 * Dynamic WebGL/Canvas 2D Particle Neural Mesh, Floating Cyber Packets & Radar Pulses
 */

(function () {
    'use strict';

    // Check prefers-reduced-motion
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        return;
    }

    let canvas = document.getElementById('cyber-bg-canvas');
    if (!canvas) {
        canvas = document.createElement('canvas');
        canvas.id = 'cyber-bg-canvas';
        canvas.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;z-index:0;pointer-events:none;';
        document.body.prepend(canvas);
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let dpr = 1;

    // Mouse coordinates
    const mouse = {
        x: -1000,
        y: -1000,
        radius: 160,
        active: false
    };

    // Configuration
    const CONFIG = {
        nodeCount: Math.min(Math.floor((window.innerWidth * window.innerHeight) / 14000), 90),
        packetCount: 16,
        maxDistance: 150,
        colors: {
            primary: 'rgba(255, 23, 68, ',      // Crimson Red
            secondary: 'rgba(255, 109, 0, ',    // Ember Orange
            cyan: 'rgba(0, 229, 255, ',         // Electric Cyan
            grid: 'rgba(255, 23, 68, 0.03)'
        }
    };

    // Particle Classes
    class Node {
        constructor() {
            this.reset();
            this.x = Math.random() * width;
            this.y = Math.random() * height;
        }

        reset() {
            this.x = Math.random() * width;
            this.y = Math.random() * height;
            this.vx = (Math.random() - 0.5) * 0.7;
            this.vy = (Math.random() - 0.5) * 0.7;
            this.radius = Math.random() * 2.2 + 1.2;
            this.baseRadius = this.radius;
            this.isSpecial = Math.random() > 0.8;
            this.pulseAngle = Math.random() * Math.PI * 2;
            this.pulseSpeed = 0.03 + Math.random() * 0.04;
            this.alpha = Math.random() * 0.5 + 0.3;
        }

        update() {
            this.x += this.vx;
            this.y += this.vy;

            // Bounce on boundaries
            if (this.x < 0 || this.x > width) this.vx *= -1;
            if (this.y < 0 || this.y > height) this.vy *= -1;

            this.pulseAngle += this.pulseSpeed;

            // Mouse proximity interaction
            if (mouse.active) {
                const dx = mouse.x - this.x;
                const dy = mouse.y - this.y;
                const dist = Math.sqrt(dx * dx + dy * dy);

                if (dist < mouse.radius) {
                    const force = (mouse.radius - dist) / mouse.radius;
                    const angle = Math.atan2(dy, dx);
                    this.x -= Math.cos(angle) * force * 3;
                    this.y -= Math.sin(angle) * force * 3;
                    this.radius = this.baseRadius + force * 2.5;
                } else {
                    this.radius = this.baseRadius;
                }
            }
        }

        draw() {
            const pulse = (Math.sin(this.pulseAngle) + 1) * 0.5;
            const currentAlpha = Math.min(1, this.alpha + pulse * 0.3);
            const colorPrefix = this.isSpecial ? CONFIG.colors.secondary : CONFIG.colors.primary;

            ctx.beginPath();
            ctx.arc(this.x, this.y, this.radius + (this.isSpecial ? pulse * 1.5 : 0), 0, Math.PI * 2);
            ctx.fillStyle = colorPrefix + currentAlpha + ')';
            ctx.shadowBlur = this.isSpecial ? 12 : 6;
            ctx.shadowColor = colorPrefix + '0.8)';
            ctx.fill();
            ctx.shadowBlur = 0; // reset
        }
    }

    // Floating Cyber Data Packet (Hex / Binary telemetry stream)
    class CyberPacket {
        constructor() {
            this.reset();
        }

        reset() {
            this.x = Math.random() * width;
            this.y = height + Math.random() * 100;
            this.speed = Math.random() * 1.2 + 0.5;
            this.size = Math.random() * 10 + 9;
            this.alpha = Math.random() * 0.4 + 0.15;
            const hexCodes = ['0xFA', '0x17', 'VAPT', '0xFF', 'ETH0', 'SYN', 'ACK', 'AI:OK', 'AES', 'SHA256', '0x99', 'TLS1.3', 'SEC'];
            this.text = hexCodes[Math.floor(Math.random() * hexCodes.length)];
            this.color = Math.random() > 0.4 ? CONFIG.colors.primary : CONFIG.colors.secondary;
        }

        update() {
            this.y -= this.speed;
            if (this.y < -30) {
                this.reset();
            }
        }

        draw() {
            ctx.font = `${this.size}px 'JetBrains Mono', monospace`;
            ctx.fillStyle = this.color + this.alpha + ')';
            ctx.fillText(this.text, this.x, this.y);
        }
    }

    // Expanding Radar Pulse Wave
    class RadarPulse {
        constructor(x, y) {
            this.x = x || width * 0.5;
            this.y = y || height * 0.4;
            this.radius = 10;
            this.maxRadius = Math.max(width, height) * 0.75;
            this.speed = 2.4;
            this.alpha = 0.35;
        }

        update() {
            this.radius += this.speed;
            this.alpha = Math.max(0, 0.35 * (1 - this.radius / this.maxRadius));
        }

        draw() {
            if (this.alpha <= 0) return;
            ctx.beginPath();
            ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
            ctx.strokeStyle = CONFIG.colors.primary + this.alpha + ')';
            ctx.lineWidth = 1.2;
            ctx.stroke();

            // Inner echo ring
            if (this.radius > 60) {
                ctx.beginPath();
                ctx.arc(this.x, this.y, this.radius - 40, 0, Math.PI * 2);
                ctx.strokeStyle = CONFIG.colors.secondary + (this.alpha * 0.5) + ')';
                ctx.lineWidth = 0.8;
                ctx.stroke();
            }
        }

        isDead() {
            return this.radius >= this.maxRadius || this.alpha <= 0;
        }
    }

    // Collections
    let nodes = [];
    let packets = [];
    let pulses = [];

    function initElements() {
        CONFIG.nodeCount = Math.min(Math.floor((width * height) / 14000), 100);
        nodes = [];
        for (let i = 0; i < CONFIG.nodeCount; i++) {
            nodes.push(new Node());
        }

        packets = [];
        for (let i = 0; i < CONFIG.packetCount; i++) {
            packets.push(new CyberPacket());
        }

        pulses = [new RadarPulse(width * 0.75, height * 0.3)];
    }

    function resize() {
        dpr = window.devicePixelRatio || 1;
        width = window.innerWidth;
        height = window.innerHeight;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        ctx.scale(dpr, dpr);
        initElements();
    }

    window.addEventListener('resize', debounce(resize, 200));

    // Mouse listeners
    window.addEventListener('mousemove', (e) => {
        mouse.x = e.clientX;
        mouse.y = e.clientY;
        mouse.active = true;
    });

    window.addEventListener('mouseleave', () => {
        mouse.active = false;
        mouse.x = -1000;
        mouse.y = -1000;
    });

    // Spawn radar pulse on click
    window.addEventListener('click', (e) => {
        pulses.push(new RadarPulse(e.clientX, e.clientY));
        if (pulses.length > 5) pulses.shift();
    });

    // Auto trigger radar pulse periodically
    setInterval(() => {
        if (document.visibilityState === 'visible' && pulses.length < 3) {
            const rx = Math.random() * width;
            const ry = Math.random() * (height * 0.6);
            pulses.push(new RadarPulse(rx, ry));
        }
    }, 6000);

    function drawGrid() {
        const gridSize = 60;
        ctx.strokeStyle = 'rgba(255, 23, 68, 0.025)';
        ctx.lineWidth = 0.7;

        ctx.beginPath();
        for (let x = 0; x < width; x += gridSize) {
            ctx.moveTo(x, 0);
            ctx.lineTo(x, height);
        }
        for (let y = 0; y < height; y += gridSize) {
            ctx.moveTo(0, y);
            ctx.lineTo(width, y);
        }
        ctx.stroke();
    }

    function drawConnections() {
        for (let i = 0; i < nodes.length; i++) {
            for (let j = i + 1; j < nodes.length; j++) {
                const dx = nodes[i].x - nodes[j].x;
                const dy = nodes[i].y - nodes[j].y;
                const dist = Math.sqrt(dx * dx + dy * dy);

                if (dist < CONFIG.maxDistance) {
                    const alpha = (1 - dist / CONFIG.maxDistance) * 0.25;
                    ctx.beginPath();
                    ctx.moveTo(nodes[i].x, nodes[i].y);
                    ctx.lineTo(nodes[j].x, nodes[j].y);
                    ctx.strokeStyle = `rgba(255, 23, 68, ${alpha})`;
                    ctx.lineWidth = 0.85;
                    ctx.stroke();
                }
            }

            // Connection to mouse
            if (mouse.active) {
                const dx = nodes[i].x - mouse.x;
                const dy = nodes[i].y - mouse.y;
                const dist = Math.sqrt(dx * dx + dy * dy);

                if (dist < mouse.radius * 1.1) {
                    const alpha = (1 - dist / (mouse.radius * 1.1)) * 0.45;
                    ctx.beginPath();
                    ctx.moveTo(nodes[i].x, nodes[i].y);
                    ctx.lineTo(mouse.x, mouse.y);
                    ctx.strokeStyle = `rgba(255, 109, 0, ${alpha})`;
                    ctx.lineWidth = 1.1;
                    ctx.stroke();
                }
            }
        }
    }

    // Animation Loop
    let animationFrameId;

    function animate() {
        ctx.clearRect(0, 0, width, height);

        // Draw subtle background grid
        drawGrid();

        // Update & draw radar pulses
        for (let i = pulses.length - 1; i >= 0; i--) {
            pulses[i].update();
            pulses[i].draw();
            if (pulses[i].isDead()) {
                pulses.splice(i, 1);
            }
        }

        // Draw node-to-node network connections
        drawConnections();

        // Update & draw nodes
        for (let i = 0; i < nodes.length; i++) {
            nodes[i].update();
            nodes[i].draw();
        }

        // Update & draw cyber data telemetry stream
        for (let i = 0; i < packets.length; i++) {
            packets[i].update();
            packets[i].draw();
        }

        // Mouse glow aura
        if (mouse.active) {
            const radGrad = ctx.createRadialGradient(mouse.x, mouse.y, 0, mouse.x, mouse.y, mouse.radius);
            radGrad.addColorStop(0, 'rgba(255, 23, 68, 0.08)');
            radGrad.addColorStop(0.5, 'rgba(255, 109, 0, 0.03)');
            radGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
            ctx.fillStyle = radGrad;
            ctx.beginPath();
            ctx.arc(mouse.x, mouse.y, mouse.radius, 0, Math.PI * 2);
            ctx.fill();
        }

        animationFrameId = requestAnimationFrame(animate);
    }

    function debounce(func, wait) {
        let timeout;
        return function (...args) {
            clearTimeout(timeout);
            timeout = setTimeout(() => func.apply(this, args), wait);
        };
    }

    // Initialize
    resize();
    animate();

    // Pause when tab hidden to save battery
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) {
            cancelAnimationFrame(animationFrameId);
        } else {
            animate();
        }
    });
})();
