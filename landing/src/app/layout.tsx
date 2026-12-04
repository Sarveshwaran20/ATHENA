import type { Metadata } from "next";
import { BarbaTransitionShell } from "@/components/BarbaTransitionShell";
import "./globals.css";

export const metadata: Metadata = {
  title: "ATHENA Bastion — Deterministic Pre-LLM Security & Deception",
  description:
    "Sub-5ms PyTorch CNN pre-scanning, MCP SHA-256 pinning, and active honeypot deception before llama3.2:3b sees a single token.",
  other: {
    "darkreader-lock": "",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <meta name="darkreader-lock" />
      </head>
      <body
        suppressHydrationWarning
        className="min-h-screen bg-[#050709] text-[#EEF3F8] antialiased selection:bg-[#34D399]/30 selection:text-[#EEF3F8]"
      >
        <BarbaTransitionShell>{children}</BarbaTransitionShell>
      </body>
    </html>
  );
}
