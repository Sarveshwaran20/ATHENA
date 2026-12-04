"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import gsap from "gsap";
import { LogoImage } from "./logo/LogoImage";
import { CustomBootLoader } from "./CustomBootLoader";
import { Navbar } from "./Navbar";

export type AuthEntryMode = "signin" | "signup";

interface BarbaNavContextValue {
  openAuthRoute: (mode?: AuthEntryMode) => void;
  scrollToSection: (sectionId: string) => void;
  isTransitioning: boolean;
}

const BarbaNavContext = createContext<BarbaNavContextValue>({
  openAuthRoute: () => {},
  scrollToSection: () => {},
  isTransitioning: false,
});

export function useBarbaNavigation() {
  return useContext(BarbaNavContext);
}

const CURTAIN_SLATS = [0, 1, 2, 3, 4];

export function BarbaTransitionShell({ children }: { children: ReactNode }) {
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const slatsRef = useRef<Array<HTMLDivElement | null>>([]);
  const badgeRef = useRef<HTMLDivElement | null>(null);
  const progressBarRef = useRef<HTMLDivElement | null>(null);

  const [isTransitioning, setIsTransitioning] = useState(false);
  const [transitionLabel, setTransitionLabel] = useState("Opening Operator Sign In");
  const barbaReadyRef = useRef(false);

  const resolveConsoleBase = useCallback(() => {
    const configured = process.env.NEXT_PUBLIC_CONSOLE_URL?.trim();
    if (configured) return configured.replace(/\/+$/, "");
    if (typeof window !== "undefined") {
      return `${window.location.protocol}//${window.location.hostname}:5173`;
    }
    return "http://localhost:5173";
  }, []);

  useEffect(() => {
    if (barbaReadyRef.current || !wrapperRef.current) return;
    barbaReadyRef.current = true;
    let cancelled = false;

    void import("@barba/core")
      .then(({ default: barba }) => {
        if (cancelled || !wrapperRef.current) return;
        barba.init({
          preventRunning: true,
          prevent: () => true,
          transitions: [
            {
              name: "athena-slat-aperture",
            },
          ],
        });
      })
      .catch(() => {
        // Ignore re-init under HMR
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const scrollToSection = useCallback((sectionId: string) => {
    const cleanId = sectionId.replace(/^#/, "");
    const el = document.getElementById(cleanId);
    if (!el) return;
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }, []);

  const openAuthRoute = useCallback(
    (mode: AuthEntryMode = "signin") => {
      if (isTransitioning) return;
      const targetUrl = `${resolveConsoleBase()}/login?mode=${mode}`;
      setTransitionLabel(
        mode === "signup"
          ? "Opening Operator Registration"
          : "Opening Operator Sign In",
      );
      setIsTransitioning(true);

      const slats = slatsRef.current.filter((el): el is HTMLDivElement => el !== null);
      const tl = gsap.timeline({
        onComplete: () => {
          window.location.assign(targetUrl);
        },
      });

      if (containerRef.current) {
        tl.to(containerRef.current, {
          opacity: 0.35,
          y: -10,
          duration: 0.24,
          ease: "power2.in",
        });
      }

      if (slats.length > 0) {
        tl.fromTo(
          slats,
          { scaleY: 0, transformOrigin: "bottom center" },
          {
            scaleY: 1,
            duration: 0.38,
            stagger: 0.045,
            ease: "expo.inOut",
          },
          "<0.04",
        );
      }

      tl.fromTo(
        badgeRef.current,
        { opacity: 0, y: 14, scale: 0.96 },
        { opacity: 1, y: 0, scale: 1, duration: 0.22, ease: "power3.out" },
        "-=0.14",
      ).fromTo(
        progressBarRef.current,
        { scaleX: 0 },
        { scaleX: 1, duration: 0.28, transformOrigin: "left center", ease: "power2.out" },
        "<",
      );
    },
    [resolveConsoleBase, isTransitioning],
  );

  return (
    <BarbaNavContext.Provider
      value={{ openAuthRoute, scrollToSection, isTransitioning }}
    >
      <div ref={wrapperRef} data-barba="wrapper" className="relative min-h-screen bg-[#050709]">
        <CustomBootLoader />

        {/* Multi-Slatted Staggered Aperture Transition Curtain */}
        <div
          aria-hidden="true"
          className={`fixed inset-0 z-50 pointer-events-none overflow-hidden ${
            isTransitioning ? "block" : "hidden"
          }`}
        >
          <div className="grid h-full w-full grid-cols-5">
            {CURTAIN_SLATS.map((idx) => (
              <div
                key={idx}
                ref={(el) => {
                  slatsRef.current[idx] = el;
                }}
                className="h-full border-r border-[#1D2633]/60 bg-[#080C11] last:border-r-0"
                style={{ transform: "scaleY(0)" }}
              />
            ))}
          </div>

          <div
            ref={badgeRef}
            className="absolute inset-0 flex flex-col items-center justify-center gap-4 px-4"
            style={{ opacity: 0 }}
          >
            <div className="flex items-center gap-3.5 rounded-xl border border-[#1D2633] bg-[#0B0F14]/95 px-5 py-3.5 shadow-2xl">
              <LogoImage variant="emblem" tone="dark" height={34} className="shrink-0" />
              <div>
                <p className="font-mono text-xs font-semibold tracking-wider text-[#34D399]">
                  {transitionLabel}
                </p>
                <p className="text-[11px] text-[#8899AE]">
                  Barba.js &times; GSAP Authentication Gateway
                </p>
              </div>
            </div>
            <div className="h-[2px] w-56 overflow-hidden rounded-full bg-[#121821]">
              <div
                ref={progressBarRef}
                className="h-full w-full bg-gradient-to-r from-[#2FA062] to-[#34D399]"
              />
            </div>
          </div>
        </div>

        <Navbar />

        <div
          ref={containerRef}
          data-barba="container"
          data-barba-namespace="athena-home"
        >
          {children}
        </div>
      </div>
    </BarbaNavContext.Provider>
  );
}
