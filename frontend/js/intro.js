/* ==========================================================================
   CYVERION – INTERACTIVE LANDING PAGE SCRIPT
   Interactive HUD, Live CLI Sandbox, Threat Telemetry Stream & Animations
   ========================================================================== */

document.addEventListener('DOMContentLoaded', () => {

    // ==========================================================================
    // 1. HEADER SCROLL EFFECT
    // ==========================================================================
    const header = document.getElementById('mainHeader');
    window.addEventListener('scroll', () => {
        if (window.scrollY > 40) {
            header.classList.add('scrolled');
        } else {
            header.classList.remove('scrolled');
        }
    });


    // ==========================================================================
    // 2. HUD TAB SWITCHER (Radar / Feeds / Agents)
    // ==========================================================================
    const tabBtns = document.querySelectorAll('.hud-tab-btn');
    const tabContents = document.querySelectorAll('.hud-view-content');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const targetTab = btn.getAttribute('data-tab');

            tabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));

            btn.classList.add('active');
            const activeContent = document.getElementById(targetTab);
            if (activeContent) {
                activeContent.classList.add('active');
            }
        });
    });


    // ==========================================================================
    // 3. PERIODIC THREAT FEED SIMULATION IN HUD
    // ==========================================================================
    const simulatedThreats = [
        { badge: 'CRIT', badgeClass: 'crit', name: 'NoSQL Injection in Auth Route', action: 'SANITIZED' },
        { badge: 'HIGH', badgeClass: 'high', name: 'GraphQL Query Depth Limit Exceeded', action: 'THROTTLED' },
        { badge: 'AI-DAST', badgeClass: 'ai', name: 'CSRF Token Missing on POST /api/transfer', action: 'CONTAINED' },
        { badge: 'CRIT', badgeClass: 'crit', name: 'Log4j / JNDI Probe Detected', action: 'NEUTRALIZED' },
        { badge: 'AI-SAST', badgeClass: 'ai', name: 'Hardcoded AWS S3 Secret in frontend.js', action: 'AUTO-ROTATED' },
        { badge: 'HIGH', badgeClass: 'high', name: 'Unrestricted File Upload (.php5 bypass)', action: 'QUARANTINED' }
    ];

    let threatIdx = 0;
    const streamContainer = document.getElementById('threatStreamMini');
    const fullStreamContainer = document.getElementById('fullThreatStream');

    function addNewThreatFeed() {
        if (!streamContainer) return;
        const threat = simulatedThreats[threatIdx % simulatedThreats.length];
        threatIdx++;

        const item = document.createElement('div');
        item.className = 'threat-item';
        item.style.opacity = '0';
        item.style.transform = 'translateY(-10px)';
        item.innerHTML = `
            <div class="threat-left">
                <span class="threat-badge ${threat.badgeClass}">${threat.badge}</span>
                <span class="threat-name">${threat.name}</span>
            </div>
            <span class="threat-action">${threat.action}</span>
        `;

        // Add to mini stream
        if (streamContainer.firstChild) {
            streamContainer.insertBefore(item, streamContainer.firstChild);
        } else {
            streamContainer.appendChild(item);
        }

        // Add to full stream
        if (fullStreamContainer) {
            const clone = item.cloneNode(true);
            clone.style.opacity = '1';
            clone.style.transform = 'none';
            fullStreamContainer.insertBefore(clone, fullStreamContainer.firstChild);
            if (fullStreamContainer.children.length > 8) {
                fullStreamContainer.removeChild(fullStreamContainer.lastChild);
            }
        }

        // Animate in
        requestAnimationFrame(() => {
            item.style.transition = 'all 0.4s ease';
            item.style.opacity = '1';
            item.style.transform = 'translateY(0)';
        });

        // Keep maximum 3 items in mini
        while (streamContainer.children.length > 3) {
            streamContainer.removeChild(streamContainer.lastChild);
        }
    }

    setInterval(addNewThreatFeed, 4500);


    // ==========================================================================
    // 4. INTERACTIVE CLI SANDBOX TERMINAL
    // ==========================================================================
    const terminalBody = document.getElementById('interactiveTerminalBody');
    const terminalInput = document.getElementById('terminalInput');
    const quickCmdBtns = document.querySelectorAll('.quick-cmd-btn');

    function logTerminal(text, type = 'dim') {
        if (!terminalBody) return;
        const line = document.createElement('div');
        line.className = 'terminal-line';
        line.innerHTML = `<span class="t-${type}">${text}</span>`;
        terminalBody.appendChild(line);
        terminalBody.scrollTop = terminalBody.scrollHeight;
    }

    const commandHandlers = {
        help: () => {
            logTerminal('Available Commands in Cyverion Sec-Shell:', 'cyan');
            logTerminal('  scan [target]    - Trigger full SAST + DAST multi-agent security scan', 'dim');
            logTerminal('  recon [domain]   - Run OSINT domain & infrastructure enumeration', 'dim');
            logTerminal('  agents           - List active AI vulnerability testing micro-agents', 'dim');
            logTerminal('  exploit [cve]    - Safe sandbox exploitation proof-of-concept run', 'dim');
            logTerminal('  remediate        - Generate AI code patch & automated PR preview', 'dim');
            logTerminal('  status           - View current autonomous security posture & cluster load', 'dim');
            logTerminal('  clear            - Clear terminal screen', 'dim');
        },
        scan: (args) => {
            const target = args.length ? args.join(' ') : 'production-cluster.internal';
            logTerminal(`[>] Initiating autonomous multi-agent VAPT scan on ${target}...`, 'cyan');
            setTimeout(() => logTerminal(`[+] [Stage 1/4] Port scan completed: 443 (HTTPS), 8080 (API), 22 (SSH filtered).`, 'green'), 400);
            setTimeout(() => logTerminal(`[+] [Stage 2/4] AST SAST Engine inspected 1,420 source files in 84ms.`, 'green'), 900);
            setTimeout(() => logTerminal(`[!] [Stage 3/4] DAST Agent found HIGH risk: Blind SQL Injection on /api/v2/auth.`, 'red'), 1500);
            setTimeout(() => logTerminal(`[✓] [Stage 4/4] Automated Remediation patch generated and ready in Developer Hub!`, 'ember'), 2100);
        },
        recon: (args) => {
            const domain = args.length ? args.join(' ') : 'cyverion.ai';
            logTerminal(`[>] Executing Deep OSINT & Subdomain Enumeration for ${domain}...`, 'cyan');
            setTimeout(() => logTerminal(`[+] DNS records resolved: A, AAAA, MX, TXT (SPF/DMARC: VALID)`, 'green'), 500);
            setTimeout(() => logTerminal(`[+] Discovered 14 subdomains across Cloudflare & AWS Route53`, 'green'), 1000);
            setTimeout(() => logTerminal(`[+] SSL Certificate valid: TLS 1.3 | SHA256 (Exp: 2027-04-12)`, 'green'), 1400);
        },
        agents: () => {
            logTerminal('[*] Active Multi-Agent Security Fleet Status:', 'cyan');
            logTerminal('  [1] SQLi Injection Agent       -> ONLINE (Latency: 14ms)', 'green');
            logTerminal('  [2] XSS & DOM Fuzzer           -> ONLINE (Latency: 18ms)', 'green');
            logTerminal('  [3] SSRF & Cloud Metadata      -> ONLINE (Latency: 22ms)', 'green');
            logTerminal('  [4] Auth & JWT Cracker         -> ONLINE (Latency: 12ms)', 'green');
            logTerminal('  [5] AST Neural Patch Engine    -> ARMED  (Ready to remediate)', 'ember');
        },
        exploit: (args) => {
            const vuln = args.length ? args[0] : 'sqli';
            logTerminal(`[>] Launching non-destructive exploit emulation for [${vuln.toUpperCase()}] in secure sandbox...`, 'cyan');
            setTimeout(() => logTerminal(`[*] Generating polymorphic payload with WAF evasion heuristics...`, 'dim'), 400);
            setTimeout(() => logTerminal(`[!] Response delta detected: 5.2s sleep delay confirmed vulnerability!`, 'red'), 1100);
            setTimeout(() => logTerminal(`[✓] True Positive Verified. CVSS v3.1 Score: 8.9 (HIGH). Auto-ticket dispatched.`, 'ember'), 1700);
        },
        remediate: () => {
            logTerminal('[>] Running Neural AST Auto-Patch Generator...', 'cyan');
            setTimeout(() => logTerminal(`[+] Analyzed taint flow in queries.py line 42: "SELECT * FROM users WHERE id = " + user_id`, 'dim'), 500);
            setTimeout(() => logTerminal(`[+] Applied Parameterized Query Prepared Statement fix.`, 'green'), 1000);
            setTimeout(() => logTerminal(`[✓] Regression test suite: 48/48 PASSED. GitHub PR #142 created successfully!`, 'ember'), 1600);
        },
        status: () => {
            logTerminal('[*] Platform Health: ALL SYSTEMS OPTIMAL', 'green');
            logTerminal('    Cluster Uptime: 99.998% | Active Scanners: 25 | False Positive Rate: 0.00%', 'dim');
        },
        clear: () => {
            if (terminalBody) {
                terminalBody.innerHTML = '';
                logTerminal('[*] Screen cleared. Ready for commands.', 'cyan');
            }
        }
    };

    function executeCommand(rawInput) {
        const trimmed = rawInput.trim();
        if (!trimmed) return;

        logTerminal(`cyverion@sec-ops:~$ ${trimmed}`, 'prompt');

        const parts = trimmed.split(/\s+/);
        const cmd = parts[0].toLowerCase();
        const args = parts.slice(1);

        if (commandHandlers[cmd]) {
            commandHandlers[cmd](args);
        } else {
            logTerminal(`[!] Command not recognized: '${cmd}'. Type 'help' for available commands.`, 'red');
        }
    }

    if (terminalInput) {
        terminalInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                const val = terminalInput.value;
                terminalInput.value = '';
                executeCommand(val);
            }
        });
    }

    quickCmdBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const cmd = btn.getAttribute('data-cmd');
            if (cmd) {
                executeCommand(cmd);
            }
        });
    });


    // ==========================================================================
    // 5. FAQ ACCORDION
    // ==========================================================================
    const faqItems = document.querySelectorAll('.faq-item');
    faqItems.forEach(item => {
        const question = item.querySelector('.faq-question');
        if (question) {
            question.addEventListener('click', () => {
                const isActive = item.classList.contains('active');
                faqItems.forEach(f => f.classList.remove('active'));
                if (!isActive) {
                    item.classList.add('active');
                }
            });
        }
    });


    // ==========================================================================
    // 6. GSAP ENTRANCE ANIMATIONS (Smooth & Elegant)
    // ==========================================================================
    if (typeof gsap !== 'undefined') {
        gsap.from('.hero-tag', { opacity: 0, y: -20, duration: 0.8, delay: 0.2, ease: 'power2.out' });
        gsap.from('.hero h1', { opacity: 0, y: 30, duration: 1, delay: 0.35, ease: 'power3.out' });
        gsap.from('.hero-description', { opacity: 0, y: 20, duration: 0.9, delay: 0.5, ease: 'power2.out' });
        gsap.from('.hero-buttons', { opacity: 0, y: 20, duration: 0.8, delay: 0.65, ease: 'power2.out' });
        gsap.from('.hero-stats .stat-item', { opacity: 0, y: 30, duration: 0.7, stagger: 0.12, delay: 0.8, ease: 'power2.out' });
        gsap.from('.command-center-hud', { opacity: 0, scale: 0.96, duration: 1.1, delay: 0.4, ease: 'power3.out' });
    }

});
