import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { personalData } from '../data/portfolio';
import { LAYOUT_TOKENS, MOTION_EASE } from '../styles/theme';
import SectionHeading from './SectionHeading';

export default function Contact() {
  const { contact, location } = personalData;
  const [submitted, setSubmitted] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitted(true);
    setTimeout(() => setSubmitted(false), 5000);
  };

  return (
    <section
      id="contact"
      className={`${LAYOUT_TOKENS.sectionSpacingClass} bg-[#08030F]/60 backdrop-blur-[2px] text-[#F8F7FC] border-t border-[#9747FF]/20 relative overflow-hidden`}
    >
      {/* Ambient Illumination When Section Enters Viewport */}
      <motion.div
        aria-hidden="true"
        initial={{ opacity: 0 }}
        whileInView={{ opacity: 1 }}
        viewport={{ once: true, amount: 0.25 }}
        transition={{ duration: 0.9, ease: MOTION_EASE }}
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_60%_50%_at_50%_65%,rgba(151,71,255,0.12)_0%,rgba(239,0,255,0.04)_45%,transparent_75%)]"
      />

      <div className={`${LAYOUT_TOKENS.containerClass} relative z-10`}>
        <SectionHeading
          eyebrow="Let's Collaborate"
          title="Get In Touch"
          subtitle="Interested in penetration testing, security automation, VAPT collaborations, or recruiting opportunities? Drop a line."
          className="mb-16"
        />

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-start max-w-5xl mx-auto">
          {/* Left Cards: Gently Illuminate When Visible */}
          <div className="lg:col-span-5 space-y-4">
            <motion.a
              href={`mailto:${contact.email}`}
              initial={{ opacity: 0, y: 18, boxShadow: '0 0 0 rgba(239,0,255,0)' }}
              whileInView={{
                opacity: 1,
                y: 0,
                boxShadow: '0 0 26px rgba(151,71,255,0.18)',
              }}
              viewport={{ once: true, amount: 0.3 }}
              transition={{ duration: 0.55, delay: 0.05, ease: MOTION_EASE }}
              className="cyber-card p-6 rounded-2xl block group"
            >
              <span className="cyber-corner cyber-corner-tl" />
              <span className="cyber-corner cyber-corner-br" />
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-[#9747FF]/18 border border-[#9747FF]/35 flex items-center justify-center text-xl text-[#E066FF] group-hover:scale-105 transition-transform duration-200">
                  ✉️
                </div>
                <div>
                  <div className="text-xs text-[#BDB4CA] font-mono uppercase tracking-wider font-medium">
                    Email Address
                  </div>
                  <div className="text-[#F8F7FC] font-semibold text-[15px] group-hover:text-[#FFD447] transition-colors">
                    {contact.email}
                  </div>
                </div>
              </div>
            </motion.a>

            <motion.a
              href="https://wa.me/918667845880"
              target="_blank"
              rel="noopener noreferrer"
              initial={{ opacity: 0, y: 18, boxShadow: '0 0 0 rgba(239,0,255,0)' }}
              whileInView={{
                opacity: 1,
                y: 0,
                boxShadow: '0 0 26px rgba(151,71,255,0.18)',
              }}
              viewport={{ once: true, amount: 0.3 }}
              transition={{ duration: 0.55, delay: 0.14, ease: MOTION_EASE }}
              className="cyber-card p-6 rounded-2xl block group"
            >
              <span className="cyber-corner cyber-corner-tl" />
              <span className="cyber-corner cyber-corner-br" />
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-emerald-600/20 border border-emerald-500/35 flex items-center justify-center text-xl text-emerald-400 group-hover:scale-105 transition-transform duration-200">
                  💬
                </div>
                <div>
                  <div className="text-xs text-[#BDB4CA] font-mono uppercase tracking-wider font-medium">
                    Phone &amp; WhatsApp
                  </div>
                  <div className="text-[#F8F7FC] font-semibold text-[15px] group-hover:text-emerald-300 transition-colors">
                    {contact.phone}
                  </div>
                </div>
              </div>
            </motion.a>

            <motion.div
              initial={{ opacity: 0, y: 18, boxShadow: '0 0 0 rgba(255,212,71,0)' }}
              whileInView={{
                opacity: 1,
                y: 0,
                boxShadow: '0 0 26px rgba(255,212,71,0.14)',
              }}
              viewport={{ once: true, amount: 0.3 }}
              transition={{ duration: 0.55, delay: 0.22, ease: MOTION_EASE }}
              className="cyber-card cyber-card-gold p-6 rounded-2xl group"
            >
              <span className="cyber-corner cyber-corner-tl" />
              <span className="cyber-corner cyber-corner-br" />
              <div className="flex items-center gap-4">
                <div className="w-12 h-12 rounded-xl bg-[#FFD447]/15 border border-[#FFD447]/35 flex items-center justify-center text-xl text-[#FFD447] group-hover:scale-105 transition-transform duration-200">
                  📍
                </div>
                <div>
                  <div className="text-xs text-[#BDB4CA] font-mono uppercase tracking-wider font-medium">
                    Location
                  </div>
                  <div className="text-[#F8F7FC] font-semibold text-[15px] group-hover:text-[#FFD447] transition-colors">
                    {location}
                  </div>
                </div>
              </div>
            </motion.div>
          </div>

          {/* Right Message Box */}
          <motion.div
            initial={{ opacity: 0, y: 22, boxShadow: '0 0 0 rgba(239,0,255,0)' }}
            whileInView={{
              opacity: 1,
              y: 0,
              boxShadow: '0 14px 44px rgba(151,71,255,0.22)',
            }}
            viewport={{ once: true, amount: 0.25 }}
            transition={{ duration: 0.6, delay: 0.12, ease: MOTION_EASE }}
            className="cyber-card lg:col-span-7 p-8 rounded-3xl relative"
          >
            <span className="cyber-corner cyber-corner-tl" />
            <span className="cyber-corner cyber-corner-tr" />
            <span className="cyber-corner cyber-corner-bl" />
            <span className="cyber-corner cyber-corner-br" />
            <h3 className="font-display text-xl font-bold tracking-[-0.015em] text-[#F8F7FC] mb-6 flex items-center gap-2.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#FFD447] shadow-[0_0_8px_#FFD447]" />
              Send an Inquiry
            </h3>
            {submitted ? (
              <div className="p-6 rounded-2xl bg-[#240A38]/75 border border-[#FFD447]/40 text-[#FFD447] text-center space-y-2">
                <div className="text-3xl">✓</div>
                <div className="font-display font-bold text-lg text-[#F8F7FC]">Message Transmitted!</div>
                <div className="text-sm text-[#BDB4CA]">Thank you for reaching out. I will get back to you shortly.</div>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="space-y-4">
                <div>
                  <label
                    htmlFor="contact-name"
                    className="block font-mono text-xs uppercase tracking-[0.12em] text-[#BDB4CA] font-semibold mb-1.5"
                  >
                    Your Name
                  </label>
                  <input
                    id="contact-name"
                    type="text"
                    required
                    placeholder="e.g. Alex Morgan"
                    className="w-full px-4 py-3 rounded-xl bg-[#08030F]/90 border border-[#9747FF]/30 text-[#F8F7FC] placeholder-[#BDB4CA]/40 focus:outline-none focus:border-[#EF00FF] transition-colors text-[15px]"
                  />
                </div>

                <div>
                  <label
                    htmlFor="contact-email"
                    className="block font-mono text-xs uppercase tracking-[0.12em] text-[#BDB4CA] font-semibold mb-1.5"
                  >
                    Your Email
                  </label>
                  <input
                    id="contact-email"
                    type="email"
                    required
                    placeholder="alex@domain.com"
                    className="w-full px-4 py-3 rounded-xl bg-[#08030F]/90 border border-[#9747FF]/30 text-[#F8F7FC] placeholder-[#BDB4CA]/40 focus:outline-none focus:border-[#EF00FF] transition-colors text-[15px]"
                  />
                </div>

                <div>
                  <label
                    htmlFor="contact-message"
                    className="block font-mono text-xs uppercase tracking-[0.12em] text-[#BDB4CA] font-semibold mb-1.5"
                  >
                    Message
                  </label>
                  <textarea
                    id="contact-message"
                    rows={4}
                    required
                    placeholder="Project inquiry, VAPT engagement, security audit..."
                    className="w-full px-4 py-3 rounded-xl bg-[#08030F]/90 border border-[#9747FF]/30 text-[#F8F7FC] placeholder-[#BDB4CA]/40 focus:outline-none focus:border-[#EF00FF] transition-colors text-[15px]"
                  />
                </div>

                <button
                  type="submit"
                  className="btn-light-shine w-full py-3.5 rounded-xl bg-gradient-to-r from-[#9747FF] to-[#EF00FF] text-[#F8F7FC] font-semibold text-[15px] shadow-[0_8px_28px_rgba(239,0,255,0.32)] hover:shadow-[0_10px_34px_rgba(239,0,255,0.5)] hover:-translate-y-0.5 transition-all duration-250"
                >
                  Send Transmission →
                </button>
              </form>
            )}
          </motion.div>
        </div>
      </div>
    </section>
  );
}
