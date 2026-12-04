"use client";

import { useRef, type ReactNode } from "react";
import { motion, useMotionValue, useSpring } from "framer-motion";

interface MagneticButtonProps {
  children: ReactNode;
  onClick?: () => void;
  variant?: "primary" | "secondary";
  className?: string;
}

export function MagneticButton({
  children,
  onClick,
  variant = "primary",
  className = "",
}: MagneticButtonProps) {
  const ref = useRef<HTMLButtonElement | null>(null);
  const rawX = useMotionValue(0);
  const rawY = useMotionValue(0);
  const x = useSpring(rawX, { stiffness: 260, damping: 18, mass: 0.5 });
  const y = useSpring(rawY, { stiffness: 260, damping: 18, mass: 0.5 });

  function handlePointerMove(e: React.PointerEvent<HTMLButtonElement>) {
    const rect = ref.current?.getBoundingClientRect();
    if (!rect) return;
    const dx = e.clientX - (rect.left + rect.width / 2);
    const dy = e.clientY - (rect.top + rect.height / 2);
    rawX.set(dx * 0.16);
    rawY.set(dy * 0.2);
  }

  function handlePointerLeave() {
    rawX.set(0);
    rawY.set(0);
  }

  const baseStyles =
    variant === "primary"
      ? "bg-[#34D399] text-[#050709] hover:bg-[#6EE7B7] shadow-[0_0_28px_rgba(52,211,153,0.22)]"
      : "border border-[#1D2633] bg-[#0B0F14] text-[#EEF3F8] hover:border-[#34D399]/50 hover:bg-[#121821]";

  return (
    <motion.button
      ref={ref}
      type="button"
      style={{ x, y }}
      whileTap={{ scale: 0.97 }}
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      onClick={onClick}
      className={`group relative inline-flex items-center gap-2 overflow-hidden rounded-lg px-5 py-2.5 text-sm font-semibold transition-colors cursor-pointer ${baseStyles} ${className}`}
    >
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-white/25 to-transparent transition-transform duration-700 group-hover:translate-x-full"
      />
      <span className="relative z-10 inline-flex items-center gap-2">{children}</span>
    </motion.button>
  );
}
