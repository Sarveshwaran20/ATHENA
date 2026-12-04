"use client";

import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import {
  Cpu,
  FileWarning,
  Globe,
  Lock,
  LogIn,
  Mail,
  UserPlus,
} from "lucide-react";
import {
  ARCHITECTURE_LAYERS,
  SCANNER_CHANNELS,
} from "@/lib/athenaData";
import { useBarbaNavigation } from "./BarbaTransitionShell";
import { MagneticButton } from "./MagneticButton";
import { PacketFlowCanvas } from "./PacketFlowCanvas";

const TICKER_ITEMS = [
  "EmailRiskCNN • 3.4 ms inference",
  "FileRiskCNN • 4.1 ms inference",
  "WebRiskCNN • 3.9 ms inference",
  "0.75 Fail-Closed Threshold",
  "SHA-256 Append-Only Audit Log",
  "MCP Schema Pinning",
  "Canary Deception Engine",
  "llama3.2:3b Guarded Inference",
];

export function LandingExperience() {
  const { openAuthRoute } = useBarbaNavigation();
  const rootRef = useRef<HTMLDivElement | null>(null);
  const [activeLayerStep, setActiveLayerStep] = useState<string>(
    ARCHITECTURE_LAYERS[0].step,
  );

  useEffect(() => {
    gsap.registerPlugin(ScrollTrigger);
    const root = rootRef.current;
    if (!root) return;

    let ctx: gsap.Context | null = null;
    const rafId = window.requestAnimationFrame(() => {
      ctx = gsap.context(() => {
        gsap.from("[data-gsap='scanner-row']", {
          x: 24,
          opacity: 0,
          duration: 0.58,
          stagger: 0.12,
          ease: "power3.out",
          clearProps: "transform,opacity",
          scrollTrigger: {
            trigger: "#scanners",
            start: "top 82%",
            once: true,
          },
        });
      }, root);
    });

    return () => {
      window.cancelAnimationFrame(rafId);
      ctx?.revert();
    };
  }, []);

  const activeLayer =
    ARCHITECTURE_LAYERS.find((l) => l.step === activeLayerStep) ??
    ARCHITECTURE_LAYERS[0];

  return (
    <div ref={rootRef} className="athena-atelier-bg relative min-h-screen overflow-x-clip">
      {/* 1. ASYMMETRIC HERO & INTERACTIVE 3D-FLIP SIGNAL PIPELINE */}
      <section
        id="overview"
        className="mx-auto max-w-7xl px-4 pb-16 pt-12 sm:px-6 lg:px-8 lg:pt-20"
      >
        <div className="grid items-center gap-12 lg:grid-cols-12">
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, delay: 0.25, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-6 lg:col-span-7"
          >
            <p className="inline-flex items-center gap-2 font-mono text-xs uppercase tracking-[0.2em] text-[#34D399]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#34D399]" />
              <span>Deterministic Pre-LLM Firewall</span>
            </p>

            <h1 className="text-4xl font-bold tracking-tight text-[#EEF3F8] sm:text-5xl lg:text-[3.35rem] lg:leading-[1.06]">
              <span className="block">Intercept threats before</span>
              <span className="block bg-gradient-to-r from-[#EEF3F8] via-[#A7F3D0] to-[#34D399] bg-clip-text text-transparent">
                your model reads a token.
              </span>
            </h1>

            <p className="max-w-xl text-base leading-relaxed text-[#8899AE]">
              Every email body, attachment, embedded URL, and MCP tool invocation passes through
              custom PyTorch CNN gates before{" "}
              <span className="font-mono text-[#EEF3F8]">llama3.2:3b</span> sees a single byte.
            </p>

            {/* Strictly Sign Up & Sign In Only */}
            <div className="flex flex-wrap items-center gap-3.5 pt-2">
              <MagneticButton
                variant="primary"
                onClick={() => openAuthRoute("signup")}
              >
                <UserPlus className="h-4 w-4" aria-hidden="true" />
                <span>Sign Up</span>
              </MagneticButton>

              <MagneticButton
                variant="secondary"
                onClick={() => openAuthRoute("signin")}
              >
                <LogIn className="h-4 w-4 text-[#34D399]" aria-hidden="true" />
                <span>Sign In</span>
              </MagneticButton>
            </div>

            {/* Minimal Metric Rule */}
            <div className="flex flex-wrap gap-8 border-t border-[#1D2633] pt-6">
              <div>
                <p className="font-mono text-xl font-bold text-[#EEF3F8]">&lt; 4.5 ms</p>
                <p className="text-xs text-[#8899AE]">CNN Gate Latency</p>
              </div>
              <div>
                <p className="font-mono text-xl font-bold text-[#34D399]">0.75 Gate</p>
                <p className="text-xs text-[#8899AE]">Fail-Closed Cutoff</p>
              </div>
              <div>
                <p className="font-mono text-xl font-bold text-[#EEF3F8]">SHA-256</p>
                <p className="text-xs text-[#8899AE]">Immutable Audit Chain</p>
              </div>
            </div>
          </motion.div>

          <div className="lg:col-span-5">
            <PacketFlowCanvas />
          </div>
        </div>
      </section>

      {/* 2. TELEMETRY TICKER RIBBON */}
      <div className="border-y border-[#1D2633] bg-[#0B0F14]/80 py-2.5 overflow-hidden">
        <div className="ticker-track font-mono text-[11px] tracking-wide text-[#8899AE]">
          {[...TICKER_ITEMS, ...TICKER_ITEMS].map((item, idx) => (
            <span key={idx} className="inline-flex items-center gap-6 px-6">
              <span className="text-[#EEF3F8]">{item}</span>
              <span className="h-1 w-1 rounded-full bg-[#34D399]" aria-hidden="true" />
            </span>
          ))}
        </div>
      </div>

      {/* 3. STICKY EDITORIAL SCROLL RAIL: 3 PYTORCH CNN CHANNELS */}
      <section id="scanners" className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
        <div className="grid gap-10 lg:grid-cols-12">
          <div className="lg:col-span-5 lg:sticky lg:top-24 lg:self-start">
            <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-[#34D399]">
              Multi-Channel Screening
            </p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight text-[#EEF3F8]">
              Three Trained CNNs Standing Between Input and Inference.
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-[#8899AE]">
              Each channel classifies untrusted payloads independently so a poisoned attachment or
              cloaked link halts execution even when visible text appears harmless.
            </p>
          </div>

          <div className="space-y-4 lg:col-span-7">
            {SCANNER_CHANNELS.map((ch, idx) => {
              const Icon = ch.id === "email" ? Mail : ch.id === "file" ? FileWarning : Globe;
              return (
                <motion.div
                  key={ch.id}
                  data-gsap="scanner-row"
                  whileHover={{ x: 4 }}
                  transition={{ type: "spring", stiffness: 360, damping: 28 }}
                  className="group relative overflow-hidden rounded-xl border border-[#1D2633] bg-[#0B0F14] p-5"
                >
                  <span
                    aria-hidden="true"
                    className="absolute inset-y-0 left-0 w-[2px] bg-[#34D399] opacity-40 transition-opacity group-hover:opacity-100"
                  />
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-xs text-[#8899AE]">0{idx + 1}</span>
                      <Icon className="h-4 w-4 text-[#34D399]" aria-hidden="true" />
                      <h3 className="text-base font-semibold text-[#EEF3F8]">{ch.name}</h3>
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <span className="rounded bg-[#121821] px-2 py-0.5 text-[#34D399]">
                        {ch.model}
                      </span>
                      <span className="text-[#8899AE]">{ch.latencyMs}</span>
                    </div>
                  </div>
                  <p className="mt-2.5 text-xs leading-relaxed text-[#8899AE]">
                    {ch.description}
                  </p>
                </motion.div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 4. INTERACTIVE ARCHITECTURE BLUEPRINT SWITCHER */}
      <section id="architecture" className="mx-auto max-w-7xl px-4 pb-20 pt-8 sm:px-6 lg:px-8">
        <div className="rounded-2xl border border-[#1D2633] bg-[#0B0F14] p-6 sm:p-8">
          <div className="flex flex-wrap items-end justify-between gap-4 border-b border-[#1D2633] pb-5">
            <div>
              <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-[#34D399]">
                Service Mesh Topology
              </p>
              <h2 className="mt-1 text-2xl font-bold text-[#EEF3F8]">
                Protection-First Architecture
              </h2>
            </div>
            <span className="font-mono text-xs text-[#8899AE]">
              Authenticated Access Required
            </span>
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-12">
            {/* Service Selector List */}
            <div className="space-y-2 lg:col-span-5">
              {ARCHITECTURE_LAYERS.map((layer) => {
                const active = layer.step === activeLayerStep;
                return (
                  <button
                    key={layer.step}
                    type="button"
                    onClick={() => setActiveLayerStep(layer.step)}
                    className={`relative flex w-full items-center justify-between rounded-xl border px-4 py-3 text-left transition-colors cursor-pointer ${
                      active
                        ? "border-[#34D399]/60 bg-[#121821] text-[#EEF3F8]"
                        : "border-[#1D2633] bg-[#050709] text-[#8899AE] hover:text-[#EEF3F8]"
                    }`}
                  >
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-xs text-[#34D399]">{layer.step}</span>
                      <span className="font-mono text-sm font-semibold">{layer.title}</span>
                    </div>
                    <span className="rounded bg-[#0B0F14] px-2 py-0.5 font-mono text-[11px] text-[#8899AE]">
                      127.0.0.1{layer.port}
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Morphing Blueprint Detail Panel */}
            <div className="lg:col-span-7">
              <AnimatePresence mode="wait">
                <motion.div
                  key={activeLayer.step}
                  initial={{ opacity: 0, x: 12 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -10 }}
                  transition={{ duration: 0.24, ease: "easeOut" }}
                  className="flex h-full flex-col justify-between rounded-xl border border-[#1D2633] bg-[#050709] p-6"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-2 font-mono text-xs text-[#34D399]">
                        <Cpu className="h-4 w-4" aria-hidden="true" />
                        <span>LAYER {activeLayer.step}</span>
                      </span>
                      <span className="rounded-md border border-[#1D4D32] bg-[#0F2A1B] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#4ADE80]">
                        PORT {activeLayer.port.replace(":", "")}
                      </span>
                    </div>
                    <h3 className="mt-4 font-mono text-xl font-bold text-[#EEF3F8]">
                      {activeLayer.title}
                    </h3>
                    <p className="mt-1 text-sm font-medium text-[#34D399]">{activeLayer.role}</p>
                    <p className="mt-4 text-sm leading-relaxed text-[#8899AE]">
                      {activeLayer.detail}
                    </p>
                  </div>

                  <div className="mt-6 flex items-center justify-between border-t border-[#1D2633] pt-4 font-mono text-[11px] text-[#8899AE]">
                    <span className="inline-flex items-center gap-1.5">
                      <Lock className="h-3.5 w-3.5 text-[#34D399]" aria-hidden="true" />
                      <span>FAIL-CLOSED POLICY VERIFIED</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => openAuthRoute("signin")}
                      className="text-[#34D399] hover:text-[#6EE7B7] cursor-pointer"
                    >
                      Sign In to Continue &rarr;
                    </button>
                  </div>
                </motion.div>
              </AnimatePresence>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
