"use client";

import { useMemo } from "react";

import { buildSvg, logoSize, type LogoTone, type LogoVariant } from "./athena-logo";
import { svgDataUri } from "./logo-export";

interface LogoImageProps {
  variant: LogoVariant;
  tone?: LogoTone;
  /** Rendered height in pixels; the width follows the artwork's proportions. */
  height: number;
  className?: string;
  priority?: boolean;
}

export function LogoImage({ variant, tone = "dark", height, className, priority }: LogoImageProps) {
  const src = useMemo(() => svgDataUri(buildSvg(variant, { tone })), [variant, tone]);
  const size = logoSize(variant);
  return (
    <img
      src={src}
      alt={`Athena Bastion ${variant}`}
      width={Math.round((height * size.width) / size.height)}
      height={height}
      className={className}
      decoding={priority ? "sync" : "async"}
    />
  );
}
