"use client";

import { motion, useScroll, useSpring } from "framer-motion";
import { LogIn, UserPlus } from "lucide-react";
import { LogoImage } from "./logo/LogoImage";
import { useBarbaNavigation } from "./BarbaTransitionShell";

export function Navbar() {
  const { openAuthRoute, scrollToSection, isTransitioning } =
    useBarbaNavigation();

  const { scrollYProgress } = useScroll();
  const smoothProgress = useSpring(scrollYProgress, {
    stiffness: 180,
    damping: 26,
    restDelta: 0.001,
  });

  const sections = [
    { id: "overview", label: "Overview" },
    { id: "scanners", label: "CNN Scanners" },
    { id: "architecture", label: "Architecture" },
  ];

  return (
    <motion.header
      initial={{ y: -16, opacity: 0 }}
      animate={{ y: 0, opacity: 1 }}
      transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
      className="sticky top-0 z-40 border-b border-[#1D2633]/80 bg-[#050709]/90 backdrop-blur-xl"
    >
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <a
          href="#overview"
          onClick={(e) => {
            e.preventDefault();
            scrollToSection("overview");
          }}
          className="flex items-center gap-3 focus:outline-none"
        >
          <LogoImage
            variant="lockup"
            tone="dark"
            height={36}
            priority
            className="shrink-0 select-none"
          />
          <span className="hidden sm:inline-block h-5 w-px bg-[#1D2633]" aria-hidden="true" />
          <span className="hidden sm:inline font-mono text-[11px] uppercase tracking-[0.14em] text-[#8899AE]">
            Pre-LLM Perimeter
          </span>
        </a>

        <nav
          aria-label="Homepage sections"
          className="hidden md:flex items-center gap-1 text-xs"
        >
          {sections.map((sec) => (
            <button
              key={sec.id}
              type="button"
              onClick={() => scrollToSection(sec.id)}
              className="rounded-md px-3 py-1.5 font-medium text-[#8899AE] hover:bg-[#121821] hover:text-[#EEF3F8] transition-colors cursor-pointer"
            >
              {sec.label}
            </button>
          ))}
        </nav>

        <div className="flex items-center gap-2.5">
          <span className="hidden lg:inline-flex items-center gap-1.5 font-mono text-[11px] text-[#4ADE80]">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#34D399]" />
            <span>{isTransitioning ? "Transitioning" : "Gate Online"}</span>
          </span>

          <button
            type="button"
            onClick={() => openAuthRoute("signin")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1D2633] bg-[#0B0F14] px-3 py-1.5 text-xs font-medium text-[#EEF3F8] hover:border-[#34D399]/50 hover:bg-[#121821] transition-colors cursor-pointer"
          >
            <LogIn className="h-3.5 w-3.5 text-[#34D399]" aria-hidden="true" />
            <span>Sign In</span>
          </button>

          <button
            type="button"
            onClick={() => openAuthRoute("signup")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#34D399] px-3.5 py-1.5 text-xs font-semibold text-[#050709] hover:bg-[#6EE7B7] transition-colors cursor-pointer"
          >
            <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sign Up</span>
          </button>
        </div>
      </div>

      {/* Scroll progress indicator anchored cleanly along bottom hairline of Navbar */}
      <motion.div
        aria-hidden="true"
        style={{ scaleX: smoothProgress, transformOrigin: "0% 50%" }}
        className="pointer-events-none absolute inset-x-0 bottom-0 h-[2px] bg-gradient-to-r from-[#2FA062] via-[#34D399] to-[#A7F3D0]"
      />
    </motion.header>
  );
}
