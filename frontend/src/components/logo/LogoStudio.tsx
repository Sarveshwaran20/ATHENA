import { useEffect, useMemo, useState } from "react";
import { Check, Copy, Download } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

import {
  LOGO_VARIANTS,
  PALETTE,
  buildJsx,
  buildSvg,
  logoSize,
  type LogoTone,
  type LogoVariant,
} from "./athena-logo";
import { LogoImage } from "./LogoImage";
import { copyText, downloadBlob, svgToPng } from "./logo-export";

type Surface = "sanctuary" | "card" | "marble";

const SURFACES: { id: Surface; name: string; hex: string; className: string }[] = [
  { id: "sanctuary", name: "Sanctuary", hex: "#0F1A14", className: "bg-background text-foreground" },
  { id: "card", name: "Card", hex: "#14231B", className: "bg-card text-card-foreground" },
  { id: "marble", name: "Marble", hex: "#F7F5EE", className: "bg-marble text-marble-foreground" },
];

const SWATCHES: { name: string; hex: string }[] = [
  { name: "Sanctuary Green", hex: PALETTE.night },
  { name: "Card Surface", hex: PALETTE.card },
  { name: "Laurel Emerald", hex: PALETTE.emerald },
  { name: "Forest Sage", hex: PALETTE.sage },
  { name: "Antique Gold", hex: PALETTE.gold },
  { name: "Burnished Gold", hex: PALETTE.bright },
  { name: "Marble Ivory", hex: PALETTE.marble },
];

const PNG_SIZES = [512, 1024, 2048] as const;

function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: { id: T; name: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex rounded-md border border-border p-0.5">
      {options.map((o) => (
        <button
          key={o.id}
          type="button"
          aria-pressed={value === o.id}
          onClick={() => onChange(o.id)}
          className={cn(
            "cursor-pointer rounded-sm px-3 py-1.5 font-display text-[11px] tracking-[0.18em] uppercase transition-colors focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-ring",
            value === o.id
              ? "bg-primary text-primary-foreground"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {o.name}
        </button>
      ))}
    </div>
  );
}

function SectionHeading({ numeral, title, children }: { numeral: string; title: string; children: string }) {
  return (
    <div className="mb-8">
      <p className="font-display text-xs tracking-[0.4em] text-primary">{numeral}</p>
      <h2 className="mt-2 font-display text-2xl tracking-[0.12em] uppercase sm:text-3xl">{title}</h2>
      <p className="mt-3 max-w-2xl text-muted-foreground">{children}</p>
    </div>
  );
}

export function LogoStudio() {
  const [variant, setVariant] = useState<LogoVariant>("emblem");
  const [surface, setSurface] = useState<Surface>("sanctuary");
  const [optical, setOptical] = useState(true);
  const [codeKind, setCodeKind] = useState<"jsx" | "svg">("jsx");
  const [withBackground, setWithBackground] = useState(false);
  const [pngSize, setPngSize] = useState<(typeof PNG_SIZES)[number]>(1024);
  const [png, setPng] = useState<Blob | null>(null);
  const [copied, setCopied] = useState(false);

  const tone: LogoTone = surface === "marble" ? "light" : "dark";
  const surfaceClass = SURFACES.find((s) => s.id === surface)?.className ?? "";
  const current = LOGO_VARIANTS.find((v) => v.id === variant);
  const size = logoSize(variant);

  const svg = useMemo(
    () => buildSvg(variant, { tone, background: withBackground }),
    [variant, tone, withBackground],
  );
  const jsx = useMemo(
    () => buildJsx(variant, { tone, background: withBackground }),
    [variant, tone, withBackground],
  );
  const code = codeKind === "jsx" ? jsx : svg;

  const scale = pngSize / Math.max(size.width, size.height);
  const pngWidth = Math.round(size.width * scale);
  const pngHeight = Math.round(size.height * scale);

  // The PNG is drawn ahead of the click so the download starts the moment the button is pressed.
  useEffect(() => {
    let stale = false;
    setPng(null);
    svgToPng(svg, pngWidth, pngHeight)
      .then((blob) => {
        if (!stale) setPng(blob);
      })
      .catch(() => {
        if (!stale) toast.error("The PNG could not be prepared. Try the SVG instead.");
      });
    return () => {
      stale = true;
    };
  }, [svg, pngWidth, pngHeight]);

  useEffect(() => {
    setCopied(false);
  }, [code]);

  const fileBase = `athena-bastion-${variant}${tone === "light" ? "-light" : ""}`;

  async function copyCode() {
    const ok = await copyText(code);
    if (ok) {
      setCopied(true);
      toast.success(codeKind === "jsx" ? "JSX component copied" : "SVG markup copied");
    } else {
      toast.error("Copying was blocked. Select the code and copy it by hand.");
    }
  }

  async function copyHex(hex: string) {
    if (await copyText(hex)) toast.success(`${hex} copied`);
  }

  const stageHeight = variant === "lockup" ? 220 : 440;
  const smallVariant: LogoVariant = optical ? "mark" : "emblem";

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border">
        <div className="mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)_auto] items-center gap-4 px-6 py-4">
          <div className="flex min-w-0 items-center gap-3">
            <LogoImage variant="mark" height={34} className="shrink-0" priority />
            <span className="truncate font-display text-sm tracking-[0.35em] text-primary">
              ATHENA BASTION
            </span>
          </div>
          <span className="font-display text-[11px] tracking-[0.3em] text-muted-foreground uppercase">
            Emblem Studio
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 pb-24">
        <section className="py-14 sm:py-20">
          <p className="font-display text-xs tracking-[0.4em] text-primary">THE OWL OF ATHENA</p>
          <h1 className="mt-4 max-w-3xl font-display text-4xl leading-tight tracking-[0.06em] sm:text-5xl">
            A seal of wisdom, built like a bastion.
          </h1>
          <p className="mt-5 max-w-2xl text-xl text-muted-foreground">
            A helmet-browed owl whose folded wings and chevron chest form a shield, set in a medallion
            of Greek key and olive. Inspect each variation, then take the files with you.
          </p>
        </section>

        <section aria-labelledby="emblem-heading">
          <h2 id="emblem-heading" className="sr-only">
            Emblem preview
          </h2>
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
            <div className="overflow-hidden rounded-lg border border-border shadow-stage">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-card px-4 py-3">
                <div className="min-w-0">
                  <p className="font-display text-sm tracking-[0.2em] uppercase">{current?.name}</p>
                  <p className="text-base text-muted-foreground">{current?.note}</p>
                </div>
                <Segmented label="Preview surface" value={surface} options={SURFACES} onChange={setSurface} />
              </div>
              <div
                data-testid="stage"
                data-surface={surface}
                className={cn(
                  "flex min-h-[520px] items-center justify-center p-8 transition-colors duration-300",
                  surfaceClass,
                )}
              >
                <LogoImage
                  variant={variant}
                  tone={tone}
                  height={stageHeight}
                  className="h-auto max-w-full"
                  priority
                />
              </div>
            </div>

            <div className="flex flex-col gap-3">
              {LOGO_VARIANTS.map((v) => (
                <button
                  key={v.id}
                  type="button"
                  aria-pressed={variant === v.id}
                  onClick={() => setVariant(v.id)}
                  className={cn(
                    "grid cursor-pointer grid-cols-[72px_minmax(0,1fr)] items-center gap-4 rounded-lg border p-3 text-left transition-colors focus-visible:outline-hidden focus-visible:ring-1 focus-visible:ring-ring",
                    variant === v.id
                      ? "border-primary bg-card"
                      : "border-border hover:border-primary/60 hover:bg-card/60",
                  )}
                >
                  <span className="flex h-[72px] w-[72px] items-center justify-center">
                    <LogoImage
                      variant={v.id}
                      height={v.id === "lockup" ? 25 : 64}
                      className="h-auto max-w-full"
                    />
                  </span>
                  <span className="min-w-0">
                    <span className="block font-display text-xs tracking-[0.2em] uppercase">{v.name}</span>
                    <span className="mt-1 block text-base leading-snug text-muted-foreground">{v.note}</span>
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>

        <div className="hairline-gold my-20" />

        <section aria-labelledby="scale-heading">
          <SectionHeading numeral="I" title="Legible at every size">
            The medallion carries the detail at large sizes. Below 48 pixels the fine linework would
            blur, so the bold monogram takes over for browser tabs.
          </SectionHeading>
          <h2 id="scale-heading" className="sr-only">
            Scale preview
          </h2>
          <div className="mb-5 flex items-center gap-3">
            <Switch id="optical" checked={optical} onCheckedChange={setOptical} />
            <Label htmlFor="optical" className="font-serif text-base">
              Use the monogram at 32 and 16 pixels
            </Label>
          </div>
          <div
            className={cn(
              "grid gap-8 rounded-lg border border-border p-6 transition-colors duration-300 sm:p-10 lg:grid-cols-[auto_minmax(0,1fr)]",
              surfaceClass,
            )}
          >
            <figure>
              <LogoImage variant="emblem" tone={tone} height={512} className="h-auto max-w-full" />
              <figcaption className="mt-4 font-display text-[11px] tracking-[0.25em] uppercase opacity-70">
                512 px · Hero and social
              </figcaption>
            </figure>

            <div className="flex flex-col justify-between gap-10">
              <figure>
                <div className="flex w-full max-w-xs items-center gap-3 rounded-md border border-current/15 p-3">
                  <LogoImage variant="emblem" tone={tone} height={64} className="shrink-0" />
                  <div className="min-w-0">
                    <p className="truncate font-display text-sm tracking-[0.25em]">ATHENA BASTION</p>
                    <p className="truncate text-base opacity-70">Security console</p>
                  </div>
                </div>
                <figcaption className="mt-4 font-display text-[11px] tracking-[0.25em] uppercase opacity-70">
                  64 px · Sidebar header
                </figcaption>
              </figure>

              <figure>
                <div className="flex items-end gap-8">
                  <LogoImage variant={smallVariant} tone={tone} height={32} />
                  <LogoImage variant={smallVariant} tone={tone} height={16} />
                </div>
                <figcaption className="mt-4 font-display text-[11px] tracking-[0.25em] uppercase opacity-70">
                  32 px and 16 px · Favicon
                </figcaption>
              </figure>

              <figure>
                <div className="flex w-full max-w-xs items-center gap-2 rounded-t-lg border border-b-0 border-current/15 px-3 py-2">
                  <LogoImage variant={smallVariant} tone={tone} height={16} className="shrink-0" />
                  <span className="truncate font-sans text-xs opacity-80">Athena Bastion — Console</span>
                  <span className="ml-auto font-sans text-xs opacity-50">×</span>
                </div>
                <div className="h-px w-full max-w-xs bg-current/15" />
                <figcaption className="mt-4 font-display text-[11px] tracking-[0.25em] uppercase opacity-70">
                  In a browser tab
                </figcaption>
              </figure>
            </div>
          </div>
        </section>

        <div className="hairline-gold my-20" />

        <section aria-labelledby="export-heading">
          <SectionHeading numeral="II" title="Take it with you">
            Files and code follow the variation and surface chosen above. The lettering is drawn as
            outlines, so nothing depends on a font being installed.
          </SectionHeading>
          <h2 id="export-heading" className="sr-only">
            Export
          </h2>

          <div className="grid gap-6 lg:grid-cols-[320px_minmax(0,1fr)]">
            <div className="flex flex-col gap-6 rounded-lg border border-border bg-card p-5">
              <div>
                <p className="font-display text-[11px] tracking-[0.25em] text-muted-foreground uppercase">
                  Selected
                </p>
                <p className="mt-1 font-display text-sm tracking-[0.15em] uppercase">
                  {current?.name} · {tone === "light" ? "for light surfaces" : "for dark surfaces"}
                </p>
              </div>

              <div className="flex items-center gap-3">
                <Switch id="backdrop" checked={withBackground} onCheckedChange={setWithBackground} />
                <Label htmlFor="backdrop" className="font-serif text-base">
                  Include the {tone === "light" ? "marble" : "sanctuary green"} background
                </Label>
              </div>

              <div>
                <p className="mb-2 font-display text-[11px] tracking-[0.25em] text-muted-foreground uppercase">
                  PNG size
                </p>
                <Segmented
                  label="PNG size"
                  value={String(pngSize)}
                  options={PNG_SIZES.map((s) => ({ id: String(s), name: `${s}` }))}
                  onChange={(v) => setPngSize(Number(v) as (typeof PNG_SIZES)[number])}
                />
                <p className="mt-2 text-base text-muted-foreground">
                  {pngWidth} × {pngHeight} pixels
                </p>
              </div>

              <div className="flex flex-col gap-2">
                <Button
                  onClick={() =>
                    downloadBlob(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }), `${fileBase}.svg`)
                  }
                  className="font-display text-xs tracking-[0.2em] uppercase"
                >
                  <Download /> Download SVG
                </Button>
                <Button
                  variant="outline"
                  disabled={!png}
                  onClick={() => png && downloadBlob(png, `${fileBase}-${pngSize}.png`)}
                  className="font-display text-xs tracking-[0.2em] uppercase"
                >
                  <Download /> Download PNG
                </Button>
              </div>
            </div>

            <div className="min-w-0 overflow-hidden rounded-lg border border-border bg-card">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
                <Segmented
                  label="Code format"
                  value={codeKind}
                  options={[
                    { id: "jsx", name: "JSX component" },
                    { id: "svg", name: "SVG markup" },
                  ]}
                  onChange={setCodeKind}
                />
                <Button
                  size="sm"
                  onClick={copyCode}
                  className="font-display text-[11px] tracking-[0.2em] uppercase"
                >
                  {copied ? <Check /> : <Copy />}
                  {codeKind === "jsx" ? "Copy JSX" : "Copy SVG"}
                </Button>
              </div>
              <p className="border-b border-border px-4 py-2 font-mono text-xs text-muted-foreground">
                {codeKind === "jsx" ? "AthenaOwlLogo.jsx" : `${fileBase}.svg`} ·{" "}
                {(code.length / 1024).toFixed(1)} KB
              </p>
              <pre
                data-testid="code"
                tabIndex={0}
                className="max-h-[420px] overflow-auto p-4 font-mono text-xs leading-relaxed text-muted-foreground"
              >
                <code>{code}</code>
              </pre>
            </div>
          </div>
        </section>

        <div className="hairline-gold my-20" />

        <section aria-labelledby="palette-heading">
          <SectionHeading numeral="III" title="Palette">
            Every colour in the emblem. Select a swatch to copy its value.
          </SectionHeading>
          <h2 id="palette-heading" className="sr-only">
            Palette
          </h2>
          <ul className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:grid-cols-7">
            {SWATCHES.map((s) => (
              <li key={s.hex + s.name}>
                <button
                  type="button"
                  onClick={() => copyHex(s.hex)}
                  className="group w-full cursor-pointer text-left focus-visible:outline-hidden"
                >
                  <span
                    className="block h-20 rounded-md border border-border transition-transform group-hover:-translate-y-0.5 group-focus-visible:ring-1 group-focus-visible:ring-ring"
                    style={{ backgroundColor: s.hex }}
                  />
                  <span className="mt-2 block font-display text-[11px] tracking-[0.15em] uppercase">
                    {s.name}
                  </span>
                  <span className="block font-mono text-xs text-muted-foreground">{s.hex}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      </main>

      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-6xl flex-col items-center gap-3 px-6 py-10">
          <LogoImage variant="lockup" height={56} className="h-auto max-w-full" />
        </div>
      </footer>
    </div>
  );
}
