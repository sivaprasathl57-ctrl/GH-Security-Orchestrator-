import React, { Suspense, lazy } from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import { motion, MotionConfig } from 'framer-motion';
import Navbar from './components/Navbar';
import Hero from './components/Hero';
import About from './components/About';
import Experience from './components/Experience';
import Skills from './components/Skills';
import CyberLab from './components/CyberLab';
import Projects from './components/Projects';
import Research from './components/Research';
import VulnerabilityDisclosures from './components/VulnerabilityDisclosures';
import MagicCursor from './components/MagicCursor';
import Certifications from './components/Certifications';
import Education from './components/Education';
import BugBounty from './components/BugBounty';
import Contact from './components/Contact';
import CyberBackdropDecor from './components/CyberBackdropDecor';
import { ValleyProvider } from './context/ValleyContext';
import Footer from './components/Footer';

const CyberPurpleBackground = lazy(() => import('./components/CyberPurpleBackground'));

function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ValleyProvider>
        <MagicCursor />
        <Router>
          <div className="bg-[#08030F] text-[#F8F7FC] font-sans min-h-screen flex flex-col relative">
          {/* Animated 3D Purple Dotted Globe + Flowing Particle Waves */}
          <Suspense fallback={<div className="fixed inset-0 bg-[#08030F] z-0" />}>
            <CyberPurpleBackground />
          </Suspense>

          {/* Animated Circuit Lines, Diagonal Beams & Right Hooded Hacker Silhouette */}
          <CyberBackdropDecor />

          {/* Portfolio Main Content Container */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.6, ease: [0.16, 1, 0.3, 1] }}
            className="flex-1 flex flex-col relative z-10"
          >
            <Navbar />
            <main className="flex-1 overflow-x-hidden relative z-10">
              <Routes>
                <Route
                  path="/"
                  element={
                    <>
                      <Hero />
                      <About />
                      <Experience />
                      <Skills />
                      <CyberLab />
                      <Projects />
                      <VulnerabilityDisclosures />
                      <Research />
                      <Certifications />
                      <Education />
                      <BugBounty />
                      <Contact />
                    </>
                  }
                />
              </Routes>
            </main>
            <Footer />
          </motion.div>
          </div>
        </Router>
      </ValleyProvider>
    </MotionConfig>
  );
}

export default App;