import { LogoImage } from "@/components/logo/LogoImage";

export default function Loading() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#050709] px-6 text-[#EEF3F8]">
      <div className="flex items-center gap-3">
        <LogoImage
          variant="emblem"
          tone="dark"
          height={36}
          className="animate-pulse select-none"
        />
        <div>
          <p className="text-xs font-semibold tracking-[0.24em]">
            ATHENA BASTION
          </p>
          <p className="font-mono text-[11px] text-[#34D399]">
            Loading Security Route
          </p>
        </div>
      </div>
    </div>
  );
}
