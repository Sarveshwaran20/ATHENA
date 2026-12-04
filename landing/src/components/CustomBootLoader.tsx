"use client";

import { useEffect, useState } from "react";
import { LogoImage } from "./logo/LogoImage";

const BOOT_CHANNELS = ["EMAIL", "FILE", "WEB"] as const;

export function CustomBootLoader() {
  const [mounted, setMounted] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [exiting, setExiting] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    setMounted(true);
    const t1 = window.setTimeout(() => setActiveStage(1), 190);
    const t2 = window.setTimeout(() => setActiveStage(2), 380);
    const t3 = window.setTimeout(() => setActiveStage(3), 570);
    const exitTimer = window.setTimeout(() => setExiting(true), 820);
    const doneTimer = window.setTimeout(() => setDone(true), 1180);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
      window.clearTimeout(t3);
      window.clearTimeout(exitTimer);
      window.clearTimeout(doneTimer);
    };
  }, []);

  if (done) return null;

  return (
    <div
      role="status"
      aria-label="Initializing ATHENA Bastion"
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center overflow-hidden bg-[#050709] px-6 transition-all duration-400 ease-[cubic-bezier(0.22,1,0.36,1)] ${
        exiting
          ? "pointer-events-none scale-[1.06] opacity-0 blur-[4px]"
          : "scale-100 opacity-100 blur-0"
      }`}
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute h-72 w-72 rounded-full bg-[#34D399]/10 blur-[90px]"
      />

      <div className="relative flex flex-col items-center gap-6">
        <div className="relative flex h-28 w-28 items-center justify-center">
          {mounted && (
            <svg
              viewBox="0 0 120 120"
              className="pointer-events-none absolute inset-0 h-28 w-28"
              aria-hidden="true"
            >
              <circle
                cx="60"
                cy="60"
                r="55"
                fill="none"
                stroke="#1D2633"
                strokeWidth="1.2"
              />
              <circle
                cx="60"
                cy="60"
                r="55"
                fill="none"
                stroke="#34D399"
                strokeWidth="1.5"
                strokeDasharray="18 14 4 14"
                strokeLinecap="round"
                className="orbit-cw"
                opacity="0.7"
              />
              <circle
                cx="60"
                cy="60"
                r="45"
                fill="none"
                stroke="#D4AF37"
                strokeWidth="1.1"
                strokeDasharray="48 110"
                strokeLinecap="round"
                className="orbit-ccw"
                opacity="0.8"
              />
            </svg>
          )}
          <LogoImage
            variant="emblem"
            tone="dark"
            height={68}
            priority
            className="relative z-10 select-none"
          />
        </div>

        <div className="text-center">
          <p className="text-xs font-semibold tracking-[0.28em] text-[#EEF3F8]">
            ATHENA BASTION
          </p>
          <p className="mt-1 font-mono text-[11px] text-[#8899AE]">
            {activeStage >= 3 ? "Perimeter Gates Armed" : "Calibrating Pre-LLM CNN Gates"}
          </p>
        </div>

        <div className="flex items-center gap-3">
          {BOOT_CHANNELS.map((ch, idx) => {
            const lit = activeStage > idx;
            return (
              <div
                key={ch}
                className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] transition-all duration-200 ${
                  lit
                    ? "border-[#1D4D32] bg-[#0F2A1B] text-[#4ADE80]"
                    : "border-[#1D2633] bg-[#0B0F14] text-[#8899AE]"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full transition-colors ${
                    lit ? "bg-[#34D399]" : "bg-[#334155]"
                  }`}
                />
                <span>{ch}</span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
