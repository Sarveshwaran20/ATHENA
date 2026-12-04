import { useEffect, useState } from "react";
import { motion } from "framer-motion";

interface CustomLoadingScreenProps {
  statusLabel?: string;
}

const GATES = ["RBAC", "TAINT", "CNN", "CANARY"] as const;

export function CustomLoadingScreen({
  statusLabel = "Arming Execution Workbench & Audit Chain",
}: CustomLoadingScreenProps) {
  const [stage, setStage] = useState(0);

  useEffect(() => {
    const timers = [
      window.setTimeout(() => setStage(1), 160),
      window.setTimeout(() => setStage(2), 320),
      window.setTimeout(() => setStage(3), 480),
      window.setTimeout(() => setStage(4), 640),
    ];
    return () => {
      for (const id of timers) window.clearTimeout(id);
    };
  }, []);

  return (
    <motion.div
      initial={{ opacity: 1 }}
      exit={{ opacity: 0, scale: 1.04, filter: "blur(4px)" }}
      transition={{ duration: 0.36, ease: [0.22, 1, 0.36, 1] }}
      role="status"
      aria-label="Loading ATHENA Bastion"
      className="dark fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#070A0D] px-6 text-[#EDF2F7]"
    >
      <div
        aria-hidden="true"
        className="pointer-events-none absolute h-64 w-64 rounded-full bg-[#34D399]/10 blur-[88px]"
      />

      <div className="relative flex flex-col items-center gap-6">
        <svg viewBox="0 0 120 120" className="h-24 w-24" aria-hidden="true">
          <circle
            cx="60"
            cy="60"
            r="50"
            fill="none"
            stroke="#1F2933"
            strokeWidth="1.2"
          />
          <motion.circle
            cx="60"
            cy="60"
            r="50"
            fill="none"
            stroke="#34D399"
            strokeWidth="1.5"
            strokeDasharray="16 14 4 14"
            strokeLinecap="round"
            animate={{ rotate: 360 }}
            transition={{ repeat: Infinity, duration: 5.5, ease: "linear" }}
            style={{ transformOrigin: "60px 60px" }}
            opacity="0.75"
          />
          <motion.circle
            cx="60"
            cy="60"
            r="39"
            fill="none"
            stroke="#2FA062"
            strokeWidth="1.2"
            strokeDasharray="44 100"
            strokeLinecap="round"
            animate={{ rotate: -360 }}
            transition={{ repeat: Infinity, duration: 7.5, ease: "linear" }}
            style={{ transformOrigin: "60px 60px" }}
          />
          <motion.path
            d="M60 30L80 39V54.5C80 67.2 71.5 78 60 82.5C48.5 78 40 67.2 40 54.5V39L60 30Z"
            fill="#0F1419"
            stroke="#34D399"
            strokeWidth="2"
            strokeLinejoin="round"
            initial={{ pathLength: 0 }}
            animate={{ pathLength: 1 }}
            transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
          />
          <circle cx="60" cy="54" r="5.5" fill="none" stroke="#34D399" strokeWidth="1.6" />
          <path
            d="M60 59.5V67"
            stroke="#34D399"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </svg>

        <div className="text-center">
          <p className="text-xs font-semibold tracking-[0.26em] text-[#EDF2F7]">
            ATHENA BASTION
          </p>
          <p className="mt-1 font-mono text-[11px] text-[#34D399]">{statusLabel}</p>
        </div>

        <div className="flex flex-wrap items-center justify-center gap-2">
          {GATES.map((gate, idx) => {
            const active = stage > idx;
            return (
              <span
                key={gate}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[10px] transition-colors ${
                  active
                    ? "border-[#1D4D32] bg-[#0F2A1B] text-[#4ADE80]"
                    : "border-[#1F2933] bg-[#0F1419] text-[#8B9BB0]"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    active ? "bg-[#34D399]" : "bg-[#334155]"
                  }`}
                />
                <span>{gate}</span>
              </span>
            );
          })}
        </div>
      </div>
    </motion.div>
  );
}
