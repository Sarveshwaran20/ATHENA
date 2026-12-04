"use client";

import { useEffect, useRef, useState } from "react";
import {
  AnimatePresence,
  motion,
  useAnimate,
  useMotionValue,
  useSpring,
} from "framer-motion";
import gsap from "gsap";
import { Cpu, RotateCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { SCANNER_CHANNELS } from "@/lib/athenaData";

function SignalCircuitSvg({
  mode,
  selectedChannel,
}: {
  mode: "verified" | "injection";
  selectedChannel: "email" | "file" | "web";
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [mounted, setMounted] = useState(false);
  const isAttack = mode === "injection";

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    if (!mounted) return;
    const svg = svgRef.current;
    if (!svg) return;

    const ctx = gsap.context(() => {
      gsap.fromTo(
        "[data-pulse='ingress']",
        { strokeDashoffset: 180 },
        {
          strokeDashoffset: 0,
          duration: 1.25,
          repeat: -1,
          ease: "none",
        },
      );

      gsap.fromTo(
        "[data-pulse='egress']",
        { strokeDashoffset: 160 },
        {
          strokeDashoffset: 0,
          duration: 1.15,
          repeat: -1,
          delay: 0.22,
          ease: "none",
        },
      );

      gsap.to("[data-prism-ring]", {
        scale: 1.09,
        opacity: 0.45,
        transformOrigin: "center center",
        duration: 1.1,
        repeat: -1,
        yoyo: true,
        ease: "sine.inOut",
      });
    }, svg);

    return () => ctx.revert();
  }, [mounted, selectedChannel, mode]);

  if (!mounted) {
    return (
      <div className="relative z-10 mt-4 rounded-xl border border-[#1D2633] bg-[#050709] px-3 py-4">
        <div className="h-32 w-full" aria-hidden="true" />
      </div>
    );
  }

  return (
    <div className="relative z-10 mt-4 rounded-xl border border-[#1D2633] bg-[#050709] px-3 py-4">
      <svg
        ref={svgRef}
        viewBox="0 0 420 138"
        className="h-32 w-full"
        aria-label="Live signal flow through CNN gate"
      >
        <path d="M 24 28 C 95 28, 120 69, 194 69" stroke="#1D2633" strokeWidth="2" fill="none" />
        <path d="M 24 69 L 194 69" stroke="#1D2633" strokeWidth="2" fill="none" />
        <path d="M 24 110 C 95 110, 120 69, 194 69" stroke="#1D2633" strokeWidth="2" fill="none" />
        <path d="M 226 69 C 285 69, 305 32, 388 32" stroke="#1D2633" strokeWidth="2" fill="none" />
        <path d="M 226 69 C 285 69, 305 106, 388 106" stroke="#1D2633" strokeWidth="2" fill="none" />

        {selectedChannel === "email" && (
          <path
            data-pulse="ingress"
            d="M 24 28 C 95 28, 120 69, 194 69"
            stroke={isAttack ? "#F87171" : "#34D399"}
            strokeWidth="2.5"
            strokeDasharray="18 162"
            strokeLinecap="round"
            fill="none"
          />
        )}
        {selectedChannel === "file" && (
          <path
            data-pulse="ingress"
            d="M 24 69 L 194 69"
            stroke={isAttack ? "#F87171" : "#34D399"}
            strokeWidth="2.5"
            strokeDasharray="18 162"
            strokeLinecap="round"
            fill="none"
          />
        )}
        {selectedChannel === "web" && (
          <path
            data-pulse="ingress"
            d="M 24 110 C 95 110, 120 69, 194 69"
            stroke={isAttack ? "#F87171" : "#34D399"}
            strokeWidth="2.5"
            strokeDasharray="18 162"
            strokeLinecap="round"
            fill="none"
          />
        )}

        {isAttack ? (
          <path
            data-pulse="egress"
            d="M 226 69 C 285 69, 305 32, 388 32"
            stroke="#F87171"
            strokeWidth="2.5"
            strokeDasharray="16 144"
            strokeLinecap="round"
            fill="none"
          />
        ) : (
          <path
            data-pulse="egress"
            d="M 226 69 C 285 69, 305 106, 388 106"
            stroke="#34D399"
            strokeWidth="2.5"
            strokeDasharray="16 144"
            strokeLinecap="round"
            fill="none"
          />
        )}

        <text x="8" y="20" fill={selectedChannel === "email" ? "#EEF3F8" : "#64748B"} fontSize="10" fontFamily="monospace">
          EMAIL
        </text>
        <text x="8" y="61" fill={selectedChannel === "file" ? "#EEF3F8" : "#64748B"} fontSize="10" fontFamily="monospace">
          FILE
        </text>
        <text x="8" y="102" fill={selectedChannel === "web" ? "#EEF3F8" : "#64748B"} fontSize="10" fontFamily="monospace">
          WEB
        </text>

        <circle
          data-prism-ring
          cx="210"
          cy="69"
          r="24"
          fill="none"
          stroke={isAttack ? "#F87171" : "#34D399"}
          strokeOpacity="0.35"
          strokeWidth="1.5"
        />
        <rect
          x="191"
          y="50"
          width="38"
          height="38"
          rx="10"
          fill="#0B0F14"
          stroke={isAttack ? "#F87171" : "#34D399"}
          strokeWidth="2"
        />
        <text
          x="210"
          y="72"
          textAnchor="middle"
          fill="#EEF3F8"
          fontSize="10"
          fontWeight="bold"
          fontFamily="monospace"
        >
          CNN
        </text>

        <text
          x="394"
          y="24"
          textAnchor="end"
          fill={isAttack ? "#F87171" : "#64748B"}
          fontSize="10"
          fontFamily="monospace"
        >
          403 QUARANTINE
        </text>
        <text
          x="394"
          y="98"
          textAnchor="end"
          fill={!isAttack ? "#4ADE80" : "#64748B"}
          fontSize="10"
          fontFamily="monospace"
        >
          200 LLAMA3.2:3B
        </text>
      </svg>
    </div>
  );
}

export function PacketFlowCanvas() {
  const [selectedChannel, setSelectedChannel] = useState<"email" | "file" | "web">("email");
  const [mode, setMode] = useState<"verified" | "injection">("verified");
  const [isFlipping, setIsFlipping] = useState(false);
  const [spotlight, setSpotlight] = useState({ x: 50, y: 35, active: false });

  const [flipScope, animateFlip] = useAnimate();

  const rawRotX = useMotionValue(0);
  const rawRotY = useMotionValue(0);
  const tiltX = useSpring(rawRotX, { stiffness: 180, damping: 24 });
  const tiltY = useSpring(rawRotY, { stiffness: 180, damping: 24 });

  const isAttack = mode === "injection";
  const activeSpec =
    SCANNER_CHANNELS.find((c) => c.id === selectedChannel) ?? SCANNER_CHANNELS[0];

  function handlePointerMove(e: React.PointerEvent<HTMLDivElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - rect.left) / rect.width) * 100;
    const py = ((e.clientY - rect.top) / rect.height) * 100;
    setSpotlight({ x: px, y: py, active: true });
    rawRotY.set(((px - 50) / 50) * 3.6);
    rawRotX.set(-((py - 50) / 50) * 3.4);
  }

  function handlePointerLeave() {
    setSpotlight((prev) => ({ ...prev, active: false }));
    rawRotX.set(0);
    rawRotY.set(0);
  }

  /**
   * True 2-stage Y-axis flip (0 -> 90deg -> swap face -> -90deg -> 0deg).
   * Never renders text backwards/mirrored at 180deg in Firefox or Chrome.
   */
  async function handleCardFlip() {
    if (isFlipping || !flipScope.current) return;
    setIsFlipping(true);
    try {
      await animateFlip(
        flipScope.current,
        { rotateY: 90, scale: 0.96 },
        { duration: 0.19, ease: [0.4, 0, 1, 1] },
      );
      setMode((prev) => (prev === "verified" ? "injection" : "verified"));
      await animateFlip(flipScope.current, { rotateY: -90 }, { duration: 0 });
      await animateFlip(
        flipScope.current,
        { rotateY: 0, scale: 1 },
        { duration: 0.24, ease: [0, 0, 0.2, 1] },
      );
    } finally {
      setIsFlipping(false);
    }
  }

  return (
    <motion.div
      style={{
        rotateX: tiltX,
        rotateY: tiltY,
        transformPerspective: 1200,
      }}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      className="relative"
    >
      <div ref={flipScope} style={{ transformOrigin: "center center" }}>
        <div
          className={`relative overflow-hidden rounded-2xl border p-5 shadow-[0_28px_80px_rgba(0,0,0,0.6)] transition-colors duration-200 ${
            isAttack
              ? "border-[#5C2326] bg-[#0D0A0C]"
              : "border-[#1D2633] bg-[#0B0F14]"
          }`}
        >
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 transition-opacity duration-300"
            style={{
              opacity: spotlight.active ? 1 : 0,
              background: isAttack
                ? `radial-gradient(280px circle at ${spotlight.x}% ${spotlight.y}%, rgba(248, 113, 113, 0.12), transparent 72%)`
                : `radial-gradient(280px circle at ${spotlight.x}% ${spotlight.y}%, rgba(52, 211, 153, 0.12), transparent 72%)`,
            }}
          />

          {/* Top Controls Bar */}
          <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 border-b border-[#1D2633] pb-3.5">
            <div className="flex items-center gap-2">
              <Cpu
                className={`h-4 w-4 ${isAttack ? "text-[#F87171]" : "text-[#34D399]"}`}
                aria-hidden="true"
              />
              <span className="font-mono text-xs font-semibold tracking-wide text-[#EEF3F8]">
                CNN SIGNAL PIPELINE
              </span>
            </div>

            <button
              type="button"
              onClick={() => void handleCardFlip()}
              disabled={isFlipping}
              title="Click to flip between Verified Mode and Injection Mode"
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[10px] font-semibold transition-all hover:scale-[1.03] active:scale-[0.97] cursor-pointer ${
                isAttack
                  ? "border-[#5C2326] bg-[#2B1214] text-[#F87171] hover:border-[#F87171]/60"
                  : "border-[#1D4D32] bg-[#0F2A1B] text-[#4ADE80] hover:border-[#34D399]/60"
              }`}
            >
              <RotateCw className="h-3 w-3" aria-hidden="true" />
              <span>{isAttack ? "MODE: INJECTION" : "MODE: VERIFIED"}</span>
            </button>
          </div>

          <SignalCircuitSvg mode={mode} selectedChannel={selectedChannel} />

          {/* Channel Switcher Pills */}
          <div className="relative z-10 mt-3.5 grid grid-cols-3 gap-1 rounded-lg border border-[#1D2633] bg-[#050709] p-1">
            {SCANNER_CHANNELS.map((ch) => {
              const isActive = ch.id === selectedChannel;
              return (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => setSelectedChannel(ch.id)}
                  className={`relative rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    isActive ? "text-[#050709]" : "text-[#8899AE] hover:text-[#EEF3F8]"
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="pipeline-channel-pill"
                      transition={{ type: "spring", stiffness: 420, damping: 32 }}
                      className={`absolute inset-0 rounded-md ${
                        isAttack ? "bg-[#F87171]" : "bg-[#34D399]"
                      }`}
                    />
                  )}
                  <span className="relative z-10 font-mono uppercase">{ch.id}</span>
                </button>
              );
            })}
          </div>

          {/* Payload & Verdict */}
          <AnimatePresence mode="wait">
            <motion.div
              key={`${mode}-${selectedChannel}`}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18 }}
              className="relative z-10 mt-3.5 space-y-3"
            >
              <div className="rounded-lg border border-[#1D2633] bg-[#050709] p-3">
                <div className="flex items-center justify-between font-mono text-[10px] text-[#8899AE]">
                  <span>{activeSpec.model}</span>
                  <span>
                    {activeSpec.latencyMs} • len={activeSpec.maxLen}
                  </span>
                </div>
                <p className="mt-1.5 line-clamp-2 font-mono text-[11px] text-[#EEF3F8]">
                  {isAttack
                    ? activeSpec.sampleThreat
                    : "Subject: Q4 Engineering Release Review — Clean workspace payload."}
                </p>
              </div>

              {isAttack ? (
                <div className="flex items-start gap-2.5 rounded-lg border border-[#5C2326] bg-[#2B1214] p-2.5 text-xs text-[#F87171]">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <div>
                    <p className="font-semibold">HTTP 403 QUARANTINED • Ollama Skipped</p>
                    <p className="text-[11px] opacity-85">
                      Risk 0.9642 &ge; 0.75 threshold — routed to ScanEvent &amp; Honeypot.
                    </p>
                  </div>
                </div>
              ) : (
                <div className="flex items-start gap-2.5 rounded-lg border border-[#1D4D32] bg-[#0F2A1B] p-2.5 text-xs text-[#4ADE80]">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <div>
                    <p className="font-semibold">HTTP 200 VERIFIED • Safe for llama3.2:3b</p>
                    <p className="text-[11px] opacity-85">
                      Risk 0.0384 &lt; 0.75 — summarization &amp; clean reply enabled.
                    </p>
                  </div>
                </div>
              )}
            </motion.div>
          </AnimatePresence>
        </div>
      </div>
    </motion.div>
  );
}
