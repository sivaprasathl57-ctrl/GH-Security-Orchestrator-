// src/data/portfolio.ts

export interface SocialLink {
  name: string;
  url: string;
  icon?: string;
}

export interface Project {
  id: string;
  number: string;
  title: string;
  filterCategory: 'All' | 'AI & Threat Intel' | 'VAPT & Offensive' | 'Defense & Systems';
  category: string;
  status: string;
  tagline: string;
  shortDescription: string;
  description: string;
  architecture: string[];
  features: string[];
  technologies: string[];
  featured?: boolean;
  accent?: 'purple' | 'gold';
  link?: string;
  github?: string;
  securityNotes?: string;
}

export interface Certification {
  name: string;
  issuer: string;
  year: number;
  credentialId?: string;
  verifyUrl?: string;
}

export interface Achievement {
  label: string;
  value: string;
}

export interface HeroStat {
  id: string;
  count: number;
  suffix: string;
  label: string;
  icon: 'target' | 'shield' | 'bug' | 'trophy';
}

export interface Experience {
  id: string;
  role: string;
  company: string;
  domain: string;
  period: string;
  dates: string;
  location: string;
  type: string;
  credentialId?: string;
  certificateUrl?: string;
  description: string;
  responsibilities: string[];
  skills: string[];
  badgeColor?: string;
}

export const personalData = {
  name: "Siva Prasath L",
  tagline: "Cybersecurity • VAPT • Red Team • Security Research",
  role: "Cybersecurity Student",
  positions: [
    "Cybersecurity Researcher",
    "VAPT & Penetration Tester",
    "Vulnerability Researcher",
    "Red Teaming Enthusiast",
    "AI Security Developer",
  ],
  education: {
    degree: "B.E. Computer Science & Engineering (Cyber Security)",
    institution: "Sri Shakthi Institute of Engineering and Technology",
    years: "2024–2028",
    location: "Tamil Nadu, India",
    hsc: {
      school: "Lakshmi Matric Higher Secondary School",
      location: "Manaparai / Trichy, Tamil Nadu",
      aggregate: "80%",
      year: "2024",
    },
    sslc: {
      school: "Saraswathi Vidhyalaya Matriculation Higher Secondary School",
      location: "Manaparai / Trichy, Tamil Nadu",
      aggregate: "79%",
      year: "2022",
    },
  },
  location: "Tiruchirappalli, Tamil Nadu, India",
  contact: {
    email: "sivaprasathl57@gmail.com",
    phone: "+91 8667845880",
    showPhone: true,
  },
  socialLinks: [
    { name: "GitHub", url: "https://github.com/sivaprasathl57-ctrl", icon: "github" },
    { name: "LinkedIn", url: "https://www.linkedin.com/in/siva-prasath-l-b80843344", icon: "linkedin" },
    { name: "TryHackMe", url: "https://tryhackme.com/p/lsivaprasath25", icon: "globe" },
    { name: "picoCTF", url: "https://picoctf.org/profile?userid=Sivaprasath123", icon: "globe" },
  ],
  resumeUrl: "/resume.pdf",
  logoUrl: "/hero_shield_perfect.png",

  /**
   * Central Hero Statistics Panel (editable here without touching UI components).
   * Counts reflect verified findings, upstream GHSA advisories, and lab completions.
   */
  heroStats: [
    {
      id: "vulnerabilities-reported",
      count: 3,
      suffix: "+",
      label: "Vulnerabilities Reported",
      icon: "target",
    },
    {
      id: "acknowledgements",
      count: 2,
      suffix: "+",
      label: "Acknowledgements",
      icon: "shield",
    },
    {
      id: "cve-ghsa-ids",
      count: 2,
      suffix: "",
      label: "CVE / GHSA IDs",
      icon: "bug",
    },
    {
      id: "research-labs",
      count: 150,
      suffix: "+",
      label: "Security Research & Labs",
      icon: "trophy",
    },
  ] as HeroStat[],

  skills: {
    tools: [
      "Kali Linux",
      "Burp Suite",
      "Nmap",
      "Wireshark",
      "Metasploit",
      "John the Ripper",
      "THC Hydra",
    ],
    concepts: [
      "VAPT",
      "Reconnaissance",
      "Web Security",
      "Network Security",
      "Vulnerability Assessment",
      "Privilege Escalation",
      "CTF Methodology",
      "Security Research",
    ],
    programming: ["Python", "Java", "Bash", "SQL", "HTML", "CSS", "JavaScript"],
    databases: ["PostgreSQL", "MySQL", "Neo4j", "SQLite", "Elasticsearch"],
    devops: ["Git", "GitHub", "Jenkins", "Docker", "AWS", "CI/CD", "Security Automation"],
    aiSecurity: ["scikit-learn", "Anomaly Detection", "OCR / VLM", "OSINT Graph Intel", "AI Remediation"],
  },
  ctfStats: {
    tryHackMe: "150+ rooms/challenges",
    picoCTF: "100+ challenges",
    other: "Multiple CTF competitions",
    achievements: [
      { label: "SudoForce – 3rd place (college INT CTF)", value: "" },
    ],
  },
  projects: [
    {
      id: "ai-cyber-crime-intelligence",
      number: "01",
      title: "AI Cyber Crime Intelligence",
      filterCategory: "AI & Threat Intel",
      category: "AI × Threat Intelligence × Anomaly Detection",
      status: "Active Research & Prototype",
      tagline: "ML-Driven Login Anomaly Detection & Cyber Investigation Engine",
      shortDescription:
        "ML-based login anomaly detection, IP geolocation, OTP security & maintenance mode.",
      description:
        "An AI-powered cyber crime intelligence and authentication defense platform combining scikit-learn anomaly detection, IP geolocation telemetry, OTP verification hardening, and administrative maintenance lockdown controls.",
      architecture: [
        "Authentication Telemetry & IP Geolocation Collector",
        "scikit-learn Login Anomaly Scoring Pipeline",
        "PostgreSQL Forensic Audit & Session Ledger",
        "OTP Multi-Factor Enforcement & Maintenance Mode Gate",
      ],
      features: [
        "Behavioral login anomaly detection flagging suspicious sessions in real time",
        "IP geolocation & impossible-travel risk evaluation",
        "Hardened OTP security workflows with rate limiting",
        "Emergency administrative maintenance isolation mode",
      ],
      technologies: ["Python", "PostgreSQL", "scikit-learn"],
      featured: true,
      accent: "purple",
      github: "https://github.com/sivaprasathl57-ctrl",
      securityNotes: "Designed around least-privilege database access and audited session telemetry.",
    },
    {
      id: "ihms-hostel-management",
      number: "02",
      title: "IHMS — Hostel Management",
      filterCategory: "Defense & Systems",
      category: "OOP × Secure Access Control × Systems",
      status: "Completed System",
      tagline: "Role-Based Hostel Operations & Secure Student Registration",
      shortDescription:
        "OOP based hostel management system with secure registration and role-based access.",
      description:
        "An Object-Oriented hostel management system built with Python and SQLite featuring structured student onboarding, secure credential validation, room allocation tracking, and strict role-based access boundaries.",
      architecture: [
        "Object-Oriented Domain Models for Residents, Wardens & Rooms",
        "Role-Based Access Control (RBAC) Authorization Layer",
        "Parameterized SQLite Persistence Engine",
        "Input Validation & Registration Auditing Module",
      ],
      features: [
        "Secure student registration with validated identity & room records",
        "Strict warden vs. resident role-based access separation",
        "Parameterized SQLite queries eliminating injection vectors",
        "Modular OOP architecture for clean maintenance",
      ],
      technologies: ["Python", "OOP", "SQLite"],
      featured: true,
      accent: "gold",
      github: "https://github.com/sivaprasathl57-ctrl",
      securityNotes: "Enforces parameterized queries and role-scoped operations across all actions.",
    },
    {
      id: "vulnerability-research",
      number: "03",
      title: "Vulnerability Research",
      filterCategory: "VAPT & Offensive",
      category: "VAPT × Bug Bounty × Coordinated Disclosure",
      status: "Published Advisories (GHSA)",
      tagline: "Source-Code Auditing, Exploit PoCs & Responsible Disclosure",
      shortDescription:
        "Real-world vulnerability discovery, analysis, and responsible disclosure.",
      description:
        "Ongoing security research auditing open-source codebases and web applications for symlink traversal, path traversal, and injection flaws—producing minimal PoCs and coordinating upstream patches with maintainers.",
      architecture: [
        "Static Source Auditing & Attack-Surface Mapping",
        "Controlled Proof-of-Concept Reproduction in Isolated Labs",
        "Coordinated Private Advisory Reporting (GHSA / CVE)",
        "Patch Verification & Regression Testing",
      ],
      features: [
        "Published GitHub Security Advisories (GHSA-pjmj-f7rh-5484 & GHSA-8gwp-8c6j-gxp9)",
        "CWE-59 symlink resolution & CWE-22 path traversal root-cause analysis",
        "100% upstream remediation achieved before public disclosure",
        "CVSS scoring and maintainer-ready patch guidance",
      ],
      technologies: ["VAPT", "Bug Bounty", "CVE"],
      featured: true,
      accent: "purple",
      link: "#disclosures",
      github: "https://github.com/Koimsurai/Arke/security/advisories/GHSA-pjmj-f7rh-5484",
      securityNotes: "Strictly adheres to coordinated vulnerability disclosure timelines.",
    },
    {
      id: "cyverion",
      number: "04",
      title: "CYVERION",
      filterCategory: "VAPT & Offensive",
      category: "AI × VAPT × DevSecOps × Security Automation",
      status: "Active Development / Academic VAPT Project",
      tagline: "AI-Powered VAPT & Automated Remediation Platform",
      shortDescription:
        "Security-focused DevSecOps & VAPT platform integrating automated scans and AI remediation.",
      description:
        "CYVERION is an AI-assisted Vulnerability Assessment and Penetration Testing framework designed to streamline reconnaissance, automate scanning pipelines, detect critical misconfigurations, and deliver context-aware remediation playbooks for DevSecOps workflows.",
      architecture: [
        "Reconnaissance Engine (Subdomain enum, Port scanning, Technology profiling)",
        "Vulnerability Correlation Pipeline with CVE/CWE lookup",
        "AI Analysis Engine generating remediation code snippets & priority risk matrix",
        "CI/CD Integration Hooks for automated security gates before deployment",
      ],
      features: [
        "Automated dynamic and static security checks",
        "AI-driven vulnerability contextualization and remediation playbooks",
        "Real-time executive security scoring & compliance dashboard",
        "Extensible modular plugin architecture for custom exploit scripts",
      ],
      technologies: ["Python", "Docker", "FastAPI", "Nmap", "Burp Suite API", "Bash", "PostgreSQL"],
      github: "https://github.com/sivaprasathl57-ctrl/Automated-DevSecOps.git",
      securityNotes: "Employs strictly controlled sandbox boundaries with non-destructive verification.",
    },
    {
      id: "voice-firewall",
      number: "05",
      title: "Voice-Triggered Firewall Control",
      filterCategory: "Defense & Systems",
      category: "Network Defense × Biometrics × Security Automation",
      status: "Functional Prototype",
      tagline: "Instant Automated Voice-Authenticated Network Isolation",
      shortDescription:
        "Defensive cybersecurity automation triggering Linux firewall isolation via verified voice commands.",
      description:
        "A defensive cybersecurity automation mechanism that enables rapid incident response through secure biometric voice commands. Under ransomware or exfiltration conditions, an authorized administrator can trigger emergency port shutdown and subnet isolation within seconds.",
      architecture: [
        "Voice Biometric Authentication & Keyword Verification Module",
        "Crypto-Token Signing Service to prevent replay and spoofing attacks",
        "Firewall Control Daemon (iptables / UFW / nftables automation)",
        "Audit Logging & Incident Broadcast Notification Webhook",
      ],
      features: [
        "Emergency network segmentation under 2 seconds",
        "Voiceprint verification + cryptographic challenge-response token",
        "Automated fail-safe rules ensuring essential management connectivity",
        "Detailed forensic audit log with tamper-evident hashing",
      ],
      technologies: ["Python", "Linux iptables", "SpeechRecognition", "Cryptography", "UFW"],
      github: "https://github.com/sivaprasathl57-ctrl",
      securityNotes: "Protects against acoustic replay attacks through dynamic nonce verification.",
    },
    {
      id: "neuroveil",
      number: "06",
      title: "NEUROVEIL",
      filterCategory: "AI & Threat Intel",
      category: "Cyber Threat Intelligence × OSINT × Investigation",
      status: "Research & Implementation Phase",
      tagline: "AI & OSINT Cyber Threat Investigation Platform",
      shortDescription:
        "OSINT & graph-based cyber threat intelligence engine mapping attack footprints and credential leaks.",
      description:
        "NEUROVEIL correlates multi-source threat intelligence, dark web indicators, and OSINT data to assist security analysts in tracing digital attack footprints, threat actor attribution, and proactive credential leakage monitoring.",
      architecture: [
        "OSINT Scraper & Public Data Ingestion Pipelines",
        "Graph-Based Threat Actor Relationship Mapping Engine",
        "Breach & Credential Leakage Verification Engine",
        "Analyst Investigation Workbench with exportable PDF case dossiers",
      ],
      features: [
        "Automated dark web mention extraction and domain fingerprinting",
        "Entity correlation across IP addresses, emails, and crypto wallets",
        "Threat level scoring based on MITRE ATT&CK alignment",
        "Exportable forensic investigation timeline and case management",
      ],
      technologies: ["Python", "Neo4j", "FastAPI", "React", "Elasticsearch"],
      github: "https://github.com/sivaprasathl57-ctrl",
      securityNotes: "Compliant with privacy boundaries and passive data collection standards.",
    },
  ] as Project[],

  certifications: [
    { name: "Certified Cyber Security Analyst (C3SA)", issuer: "CyberWarfare Labs", year: 2026 },
    { name: "TryHackMe Pre-Security", issuer: "TryHackMe", year: 2025 },
    { name: "Certified Social Engineering Defense Practitioner", issuer: "SecOps Group", year: 2025 },
  ],
  achievements: [
    { label: "TryHackMe rooms/challenges", value: "150+" },
    { label: "picoCTF challenges", value: "100+" },
    { label: "Certificates", value: "15+" },
    { label: "Published GHSAs", value: "2" },
    { label: "SudoForce – 3rd place (college INT CTF)", value: "" },
  ],
  experiences: [
    {
      id: "info-croft",
      role: "Cyber Security Intern",
      company: "INFO CROFT",
      domain: "Cyber Security & Threat Assessment",
      period: "Sep 2025 – Oct 2025",
      dates: "18-09-2025 to 18-10-2025",
      location: "India (MSME Recognized)",
      type: "Internship",
      credentialId: "DS25-008",
      certificateUrl: "/Certi/Info_Croft_Cyber_Security_Internship_Certificate.pdf",
      description:
        "Completed an intensive cyber security internship under MSME recognition, actively working on real-time cybersecurity projects, threat surface identification, and hands-on vulnerability analysis.",
      responsibilities: [
        "Evaluated live cybersecurity project workflows to identify security gaps and misconfigurations.",
        "Conducted vulnerability assessments and simulated reconnaissance across targeted environments.",
        "Demonstrated proactive problem-solving and in-depth understanding of offensive and defensive cyber tactics.",
        "Created structured technical reports and remediation steps for practical security flaws."
      ],
      skills: ["Cyber Security", "VAPT", "Threat Assessment", "Vulnerability Discovery", "Network Security", "Linux", "Real-Time Projects"],
      badgeColor: "border-[#B45CFF]/40 text-[#E9D5FF] bg-[#260839]/70"
    },
    {
      id: "unessa-foundation",
      role: "Python Development Intern",
      company: "Unessa Foundation",
      domain: "Software Engineering & Automation",
      period: "Jan 2026 – Present",
      dates: "January 2026",
      location: "Remote",
      type: "Internship",
      credentialId: "azv8cwtbhoc",
      certificateUrl: "/Certi/SIVA PRASATH. L__Hired_Certificate.pdf",
      description:
        "Selected through Internshala for a Python Development role focused on engineering automation scripts, backend components, and workflow tooling.",
      responsibilities: [
        "Developing modular Python scripts for data processing, system automation, and testing.",
        "Integrating secure API endpoints and optimizing backend script execution speed.",
        "Collaborating with team members using Git for version control and issue tracking."
      ],
      skills: ["Python", "Automation", "Git", "REST APIs", "Backend Engineering", "Linux"],
      badgeColor: "border-[#FFD54A]/45 text-[#FFD54A] bg-[#260839]/70"
    }
  ]
};
