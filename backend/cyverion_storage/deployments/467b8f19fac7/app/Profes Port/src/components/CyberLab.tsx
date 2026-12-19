import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

const commands: Record<string, string[]> = {
  help: [
    'Available commands:',
    '  nmap     - Run simulated network port scan',
    '  vapt     - Trigger automated CYVERION vulnerability check',
    '  whoami   - Display operator credentials & role',
    '  ctf      - Show active CTF rankings and achievements',
    '  clear    - Clear console screen',
  ],
  nmap: [
    'Starting Nmap 7.94 ( https://nmap.org ) at 2026-09-27 11:00 UTC',
    'Nmap scan report for security.lab (192.168.1.105)',
    'Host is up (0.00042s latency).',
    'PORT     STATE SERVICE     VERSION',
    '22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu',
    '80/tcp   open  http        nginx 1.18.0',
    '443/tcp  open  ssl/http    nginx 1.18.0',
    '8080/tcp open  http-proxy  CYVERION VAPT Gateway v1.2',
    'Nmap done: 1 IP address (1 host up) scanned in 1.48 seconds',
  ],
  vapt: [
    '[+] Initializing CYVERION AI VAPT Engine...',
    '[*] Target: https://target.lab/api/v1',
    '[+] [LOW] Missing X-Content-Type-Options header detected.',
    '[+] [MED] CORS policy misconfigured with wildcard origin.',
    '[-] [CRIT] Unauthenticated endpoint /api/v1/admin/export detected.',
    '[+] Generating AI remediation snippet & Jira vulnerability ticket...',
    '[✓] Automated DevSecOps mitigation playbook deployed.',
  ],
  whoami: [
    'Operator: Siva Prasath L',
    'Specialization: Cybersecurity | VAPT | Red Team | Security Research',
    'Institution: Sri Shakthi Institute of Engineering and Technology',
    'Status: SYSTEM OPERATIONAL // DEFENSES ACTIVE',
  ],
  ctf: [
    '[+] TryHackMe: 150+ rooms & challenge boxes completed',
    '[+] picoCTF: 100+ challenges resolved across Forensics, Web, Cryptography',
    '[+] Competition Award: SudoForce CTF — 3rd Place Winner',
  ],
};

export default function CyberLab() {
  const [inputVal, setInputVal] = useState('');
  const [history, setHistory] = useState<string[]>([
    '[*] Cybersecurity Terminal Environment v2.4 initialized.',
    '[*] Type "help" to inspect accessible laboratory diagnostic commands.',
  ]);

  const handleCommand = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = inputVal.trim().toLowerCase();
    if (!cmd) return;

    if (cmd === 'clear') {
      setHistory([]);
      setInputVal('');
      return;
    }

    const output = commands[cmd] || [
      `Command not found: "${cmd}". Type "help" for a list of valid commands.`,
    ];

    setHistory((prev) => [...prev, `$ ${cmd}`, ...output]);
    setInputVal('');
  };

  return (
    <section
      id="cyberlab"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/60 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20`}
    >
      <div className={LAYOUT_TOKENS.containerClass}>
        <SectionHeading
          eyebrow="Hands-on Simulation"
          title="Cybersecurity Terminal Lab"
          subtitle="Interact with simulated penetration testing commands and observe security automation feedback live."
          className="mb-14"
        />

        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.25 }}
          transition={{ duration: 0.6, ease: MOTION_EASE }}
          className="max-w-4xl mx-auto rounded-3xl bg-[#15071F]/88 backdrop-blur-xl border border-[#9747FF]/38 shadow-[0_16px_50px_rgba(151,71,255,0.2)] overflow-hidden font-mono"
        >
          {/* Top Bar */}
          <div className="px-6 py-4 bg-[#08030F]/85 border-b border-[#9747FF]/25 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-red-500/80 inline-block" />
              <span className="w-3 h-3 rounded-full bg-[#FFD447] inline-block" />
              <span className="w-3 h-3 rounded-full bg-emerald-500/80 inline-block" />
            </div>
            <div className="text-xs text-[#BDB4CA]">
              sivaprasath@lab-workstation:~ (bash)
            </div>
            <div className="text-xs text-[#FFD447] font-bold">
              PORT: 443 [ACTIVE]
            </div>
          </div>

          {/* Terminal Screen */}
          <div className="p-6 h-80 overflow-y-auto space-y-2 text-[13px] sm:text-sm leading-relaxed text-[#E9D5FF]">
            {history.map((line, idx) => (
              <div
                key={idx}
                className={
                  line.startsWith('$')
                    ? 'text-[#FFD447] font-bold'
                    : line.includes('CRIT')
                    ? 'text-rose-400 font-semibold'
                    : line.includes('[+]') || line.includes('[✓]')
                    ? 'text-[#E066FF]'
                    : 'text-[#BDB4CA]'
                }
              >
                {line}
              </div>
            ))}
          </div>

          {/* Command Prompt Input */}
          <form onSubmit={handleCommand} className="px-6 py-3.5 bg-[#08030F]/90 border-t border-[#9747FF]/25 flex items-center gap-3">
            <span className="text-[#FFD447] font-bold">$</span>
            <label htmlFor="cyberlab-cmd" className="sr-only">
              Terminal command
            </label>
            <input
              id="cyberlab-cmd"
              type="text"
              value={inputVal}
              onChange={(e) => setInputVal(e.target.value)}
              placeholder="type nmap, vapt, whoami, ctf, or help..."
              className="flex-1 bg-transparent text-[#F8F7FC] placeholder-[#BDB4CA]/50 text-[13px] sm:text-sm focus:outline-none"
            />
            <button
              type="submit"
              className="btn-light-shine px-4 py-1.5 rounded-lg bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] text-xs font-sans font-semibold transition-all shadow-[0_0_12px_rgba(239,0,255,0.28)]"
            >
              Execute
            </button>
          </form>
        </motion.div>
      </div>
    </section>
  );
}
