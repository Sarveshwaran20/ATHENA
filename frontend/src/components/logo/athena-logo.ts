// Athena Bastion logo artwork. Everything (preview, SVG, JSX, PNG, favicon) is derived
// from the node trees built here, so the artwork has a single source of truth.
import { CINZEL_CAP_HEIGHT, CINZEL_GLYPHS, CINZEL_SPACE } from "./cinzel-glyphs";

export type LogoVariant = "emblem" | "crest" | "mark" | "lockup";
export type LogoTone = "dark" | "light";

export interface LogoOptions {
  tone?: LogoTone;
  /** Paint a solid backdrop behind the artwork instead of leaving it transparent. */
  background?: boolean;
}

export interface SvgNode {
  tag: string;
  attrs: Record<string, string | number>;
  children: SvgNode[];
}

export const PALETTE = {
  night: "#0F1A14",
  card: "#14231B",
  marble: "#F7F5EE",
  gold: "#C5A059",
  bright: "#D4AF37",
  emerald: "#2D5A3C",
  sage: "#3B7A57",
  ivory: "#F7F5EE",
} as const;

const GOLD = "url(#ab-gold)";
const C = PALETTE;

type Pt = [number, number];
type Cmd = [string, ...number[]];

const f = (v: number) => String(Math.round(v * 10) / 10);
const el = (
  tag: string,
  attrs: Record<string, string | number> = {},
  children: SvgNode[] = [],
): SvgNode => ({ tag, attrs, children });

/** Serialises commands, passing every coordinate pair through `map`. */
function d(cmds: Cmd[], map: (p: Pt) => Pt = (p) => p): string {
  return cmds
    .map(([c, ...n]) => {
      const out: string[] = [];
      for (let i = 0; i + 1 < n.length; i += 2) {
        const [x, y] = map([n[i] ?? 0, n[i + 1] ?? 0]);
        out.push(`${f(x)} ${f(y)}`);
      }
      return `${c}${out.join(" ")}`;
    })
    .join(" ");
}

/**
 * Completes a closed, mirror-symmetric outline from its right half. The half starts with M
 * on the centre axis and ends on it; only M, L, Q and C are understood.
 */
function symmetric(half: Cmd[], axis = 256): Cmd[] {
  const mirror = (x: number) => 2 * axis - x;
  const back: Cmd[] = [];
  for (let i = half.length - 1; i > 0; i--) {
    const [c, ...n] = half[i]!;
    const prev = half[i - 1]!;
    const sx = prev[prev.length - 2] as number;
    const sy = prev[prev.length - 1] as number;
    if (c === "L") back.push(["L", mirror(sx), sy]);
    else if (c === "Q") back.push(["Q", mirror(n[0]!), n[1]!, mirror(sx), sy]);
    else if (c === "C") back.push(["C", mirror(n[2]!), n[3]!, mirror(n[0]!), n[1]!, mirror(sx), sy]);
  }
  return [...half, ...back, ["Z"]];
}

const poly = (pts: Pt[]): Cmd[] => [
  ...pts.map((p, i): Cmd => [i === 0 ? "M" : "L", p[0], p[1]]),
  ["Z"],
];
const flip = (pts: Pt[]): Pt[] => pts.map(([x, y]) => [512 - x, y]);
const polar = (cx: number, cy: number, r: number, deg: number): Pt => {
  const a = (deg * Math.PI) / 180;
  return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
};

function defs(extra: SvgNode[] = []): SvgNode {
  const stop = (offset: string, color: string) => el("stop", { offset, "stop-color": color });
  return el("defs", {}, [
    el(
      "linearGradient",
      { id: "ab-gold", x1: "0", y1: "0", x2: "1", y2: "1" },
      [stop("0", "#E6CF8A"), stop("0.38", C.bright), stop("1", C.gold)],
    ),
    el(
      "radialGradient",
      { id: "ab-field", cx: "0.5", cy: "0.42", r: "0.62" },
      [stop("0", "#1B3024"), stop("1", C.night)],
    ),
    el(
      "linearGradient",
      { id: "ab-plume", x1: "0", y1: "0", x2: "0", y2: "1" },
      [stop("0", C.sage), stop("1", C.emerald)],
    ),
    ...extra,
  ]);
}

/* ------------------------------------------------------------------ owl */

/** The detailed owl, drawn in a 512 space centred on x=256 and placed with (cx, cy, s). */
function owl(cx: number, cy: number, s: number): SvgNode[] {
  const P = ([x, y]: Pt): Pt => [cx + (x - 256) * s, cy + (y - 261) * s];
  const w = (v: number) => Math.round(v * s * 100) / 100;
  const path = (cmds: Cmd[], attrs: Record<string, string | number>) =>
    el("path", { d: d(cmds, P), ...attrs });
  const out: SvgNode[] = [];

  // Folded wings: four stepped feather blades per side, outermost first.
  const blades: Pt[][] = [
    [[362, 238], [384, 276], [374, 336], [352, 378]],
    [[346, 246], [366, 282], [357, 342], [328, 400]],
    [[330, 254], [348, 288], [340, 348], [304, 420]],
    [[314, 262], [330, 294], [323, 354], [280, 436]],
  ];
  blades.forEach((edge, i) => {
    const tip = edge[edge.length - 1]!;
    const right: Pt[] = [[256, 234], ...edge, [256, tip[1] - 14]];
    const attrs = {
      fill: i % 2 === 0 ? C.emerald : C.sage,
      stroke: C.gold,
      "stroke-width": w(1.6),
      "stroke-linejoin": "round",
    };
    out.push(path(poly(right), attrs), path(poly(flip(right)), attrs));
  });

  // Chest: a bastion shield carrying fluted chevrons.
  const chest: Cmd[] = symmetric([
    ["M", 256, 250],
    ["L", 298, 250],
    ["L", 298, 348],
    ["L", 256, 442],
  ]);
  out.push(path(chest, { fill: C.card }));
  const chevrons: SvgNode[] = [];
  for (let i = 0; i < 6; i++) {
    const y = 290 + i * 26;
    const band: Pt[] = [[196, y - 36], [256, y], [316, y - 36], [316, y - 23], [256, y + 13], [196, y - 23]];
    chevrons.push(path(poly(band), { fill: i % 2 === 0 ? C.emerald : C.sage }));
    chevrons.push(
      path([["M", 196, y - 36], ["L", 256, y], ["L", 316, y - 36]], {
        fill: "none",
        stroke: C.gold,
        "stroke-width": w(1.4),
      }),
    );
  }
  out.push(el("g", { "clip-path": "url(#ab-chest)" }, chevrons));
  out.push(
    path(chest, { fill: "none", stroke: GOLD, "stroke-width": w(2.4), "stroke-linejoin": "round" }),
  );

  // Head: helmet silhouette with ear tufts and cheek guards.
  out.push(
    path(
      symmetric([
        ["M", 256, 126],
        ["L", 296, 120],
        ["L", 366, 80],
        ["L", 362, 132],
        ["C", 376, 180, 362, 226, 322, 250],
        ["L", 296, 268],
        ["L", 256, 250],
      ]),
      { fill: "url(#ab-plume)", stroke: GOLD, "stroke-width": w(2.6), "stroke-linejoin": "round" },
    ),
  );

  // Facial ruff beneath each eye.
  const eyes: Pt[] = [[204, 190], [308, 190]];
  for (const [ex, ey] of eyes) {
    for (const [r, a0, a1] of [[41, 28, 152], [46, 48, 132]] as const) {
      const [x0, y0] = P(polar(ex, ey, r, a0));
      const [x1, y1] = P(polar(ex, ey, r, a1));
      out.push(
        el("path", {
          d: `M${f(x0)} ${f(y0)} A${f(r * s)} ${f(r * s)} 0 0 1 ${f(x1)} ${f(y1)}`,
          fill: "none",
          stroke: C.gold,
          "stroke-width": w(1.1),
          "stroke-linecap": "round",
        }),
      );
    }
  }

  // Brow ridge sweeping from the nasal bridge to the tufts, with a crest fin.
  out.push(
    path(
      symmetric([
        ["M", 256, 146],
        ["Q", 312, 132, 360, 88],
        ["Q", 346, 138, 306, 148],
        ["Q", 280, 150, 270, 176],
        ["L", 266, 200],
        ["L", 256, 208],
      ]),
      { fill: GOLD },
    ),
    path(poly([[256, 102], [263, 132], [256, 152], [249, 132]]), {
      fill: C.bright,
      stroke: C.night,
      "stroke-width": w(1),
      "stroke-linejoin": "round",
    }),
  );

  // Eyes: concentric rings, ticked iris, pupil and a glint.
  for (const [ex, ey] of eyes) {
    const [x, y] = P([ex, ey]);
    const ring = (r: number, attrs: Record<string, string | number>) =>
      el("circle", { cx: f(x), cy: f(y), r: f(r * s), ...attrs });
    out.push(
      ring(35, { fill: C.night, stroke: GOLD, "stroke-width": w(3) }),
      ring(28.5, { fill: "none", stroke: C.sage, "stroke-width": w(1.2) }),
      ring(23.5, { fill: "none", stroke: C.gold, "stroke-width": w(1.3) }),
      ring(17, {
        fill: "none",
        stroke: GOLD,
        "stroke-width": w(8),
        "stroke-dasharray": `${w(1.5)} ${w(2.06)}`,
      }),
      ring(11.5, { fill: C.night, stroke: C.bright, "stroke-width": w(1) }),
      el("circle", { cx: f(x + 4.5 * s), cy: f(y - 5 * s), r: f(3.4 * s), fill: C.ivory }),
      el("circle", { cx: f(x - 4 * s), cy: f(y + 4.5 * s), r: f(1.5 * s), fill: C.bright }),
    );
  }

  // Beak, faceted like a helmet's nasal guard.
  out.push(
    path(poly([[256, 198], [272, 217], [256, 248]]), { fill: C.bright }),
    path(poly([[256, 198], [240, 217], [256, 248]]), { fill: C.gold }),
    path(poly([[256, 198], [272, 217], [256, 248], [240, 217]]), {
      fill: "none",
      stroke: C.night,
      "stroke-width": w(1),
      "stroke-linejoin": "round",
    }),
  );
  return out;
}

function chestClip(cx: number, cy: number, s: number): SvgNode {
  const P = ([x, y]: Pt): Pt => [cx + (x - 256) * s, cy + (y - 261) * s];
  return el("clipPath", { id: "ab-chest" }, [
    el("path", {
      d: d(symmetric([["M", 256, 250], ["L", 298, 250], ["L", 298, 348], ["L", 256, 442]]), P),
    }),
  ]);
}

/* ------------------------------------------------------------ medallion */

const OWL_PLACEMENT = [256, 261, 0.86] as const;

/** Greek key along the upper rim, mirrored about the vertical axis. */
function meander(): string {
  const unit: Pt[] = [[4, 0], [0, 0], [0, 3], [3, 3], [3, 1], [1.5, 1], [1.5, 2]];
  const units = 18;
  const span = 114; // degrees per side, measured from the top
  const step = span / (units * 4);
  const parts: string[] = [];
  for (const side of [1, -1]) {
    for (let u = 0; u < units; u++) {
      const pts = unit.map(([a, v]) => polar(256, 256, 213 + v * 6, -90 + side * (u * 4 + a) * step));
      parts.push(pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${f(x)} ${f(y)}`).join(" "));
    }
  }
  return parts.join(" ");
}

/** Twin olive branches along the lower rim, tied at the base. */
function olive(): SvgNode[] {
  const out: SvgNode[] = [];
  const R = 222;
  for (const side of [1, -1]) {
    const at = (deg: number, r = R) => polar(256, 256, r, 90 - side * deg);
    const [sx, sy] = at(5);
    const [ex, ey] = at(57);
    out.push(
      el("path", {
        d: `M${f(sx)} ${f(sy)} A${R} ${R} 0 0 ${side === 1 ? 0 : 1} ${f(ex)} ${f(ey)}`,
        fill: "none",
        stroke: C.gold,
        "stroke-width": 1.5,
        "stroke-linecap": "round",
      }),
    );
    for (let i = 0; i < 9; i++) {
      const deg = 9 + i * 5.9;
      const last = i === 8;
      const lean = last ? 0 : i % 2 === 0 ? 27 : -27;
      const [bx, by] = at(deg);
      // Tangent heading away from the tie, tilted outward or inward.
      const heading = ((90 - side * deg - side * 90 - side * lean) * Math.PI) / 180;
      const len = last ? 17 : 20;
      const tip: Pt = [bx + len * Math.cos(heading), by + len * Math.sin(heading)];
      const nx = -Math.sin(heading) * 5.4;
      const ny = Math.cos(heading) * 5.4;
      const mx = (bx + tip[0]) / 2;
      const my = (by + tip[1]) / 2;
      out.push(
        el("path", {
          d: `M${f(bx)} ${f(by)} Q${f(mx + nx)} ${f(my + ny)} ${f(tip[0])} ${f(tip[1])} Q${f(mx - nx)} ${f(my - ny)} ${f(bx)} ${f(by)} Z`,
          fill: i % 2 === 0 ? C.sage : C.emerald,
          stroke: C.gold,
          "stroke-width": 0.9,
          "stroke-linejoin": "round",
        }),
      );
      if (i === 2 || i === 5) {
        const [ox, oy] = at(deg + 1, R + (i === 2 ? 7 : -7));
        out.push(el("circle", { cx: f(ox), cy: f(oy), r: 2.7, fill: C.bright }));
      }
    }
  }
  return out;
}

const diamond = (x: number, y: number, r: number, fill: string = C.bright) =>
  el("path", { d: d(poly([[x, y - r], [x + r * 0.72, y], [x, y + r], [x - r * 0.72, y]])), fill });

/** The medallion with its owl, in a 512 x 512 space. */
function medallion(): SvgNode[] {
  const ring = (r: number, attrs: Record<string, string | number>) =>
    el("circle", { cx: 256, cy: 256, r, fill: "none", ...attrs });
  const [capR, capL] = [polar(256, 256, 222, 27), polar(256, 256, 222, 153)];
  return [
    el("circle", { cx: 256, cy: 256, r: 246, fill: C.card }),
    el("circle", { cx: 256, cy: 256, r: 201, fill: "url(#ab-field)" }),
    ring(245, { stroke: GOLD, "stroke-width": 3 }),
    ring(238, { stroke: C.gold, "stroke-width": 0.9 }),
    ring(207, { stroke: C.gold, "stroke-width": 0.9 }),
    ring(201, { stroke: GOLD, "stroke-width": 2.2 }),
    ring(193, {
      stroke: C.gold,
      "stroke-width": 1.7,
      "stroke-linecap": "round",
      "stroke-dasharray": "0.1 5.96",
    }),
    el("path", {
      d: meander(),
      fill: "none",
      stroke: GOLD,
      "stroke-width": 1.7,
      "stroke-linejoin": "miter",
      "stroke-linecap": "square",
    }),
    ...olive(),
    diamond(capR[0], capR[1], 5),
    diamond(capL[0], capL[1], 5),
    diamond(256, 478, 6.5),
    ...owl(...OWL_PLACEMENT),
  ];
}

/* ----------------------------------------------------------- lettering */

/** Width of a word set in the outlined Cinzel capitals, in font units. */
function wordUnits(text: string, tracking: number): number {
  let total = 0;
  [...text].forEach((ch, i) => {
    total += ch === " " ? CINZEL_SPACE : (CINZEL_GLYPHS[ch]?.adv ?? 0);
    if (i < text.length - 1) total += tracking;
  });
  return total;
}

/** One path for a whole word, centred on `centerX` with its baseline at `baseline`. */
function word(
  text: string,
  centerX: number,
  baseline: number,
  capHeight: number,
  tracking: number,
  fill: string,
): SvgNode {
  const scale = capHeight / CINZEL_CAP_HEIGHT;
  const x = centerX - (wordUnits(text, tracking) * scale) / 2;
  let path = "M0 0";
  let pending = 0;
  for (const ch of text) {
    const glyph = CINZEL_GLYPHS[ch];
    if (!glyph) {
      pending += CINZEL_SPACE + tracking;
      continue;
    }
    if (pending) path += `m${pending} 0`;
    path += glyph.d;
    path += `m${-glyph.end[0]} ${-glyph.end[1]}`;
    pending = glyph.adv + tracking;
  }
  return el("path", {
    d: path,
    fill,
    transform: `translate(${f(x)} ${f(baseline)}) scale(${Math.round(scale * 1e5) / 1e5})`,
  });
}

function divider(cx: number, y: number, half: number): SvgNode[] {
  return [
    el("path", {
      d: `M${f(cx - half)} ${y} H${f(cx - 12)} M${f(cx + 12)} ${y} H${f(cx + half)}`,
      fill: "none",
      stroke: C.gold,
      "stroke-width": 1.2,
      "stroke-linecap": "round",
    }),
    diamond(cx, y, 5),
  ];
}

/* ------------------------------------------------------------ variants */

function mark(): SvgNode[] {
  const eye = (x: number): SvgNode[] => [
    el("circle", { cx: x, cy: 272, r: 58, fill: C.night }),
    el("circle", { cx: x, cy: 272, r: 43, fill: "none", stroke: GOLD, "stroke-width": 15 }),
    el("circle", { cx: x, cy: 272, r: 17, fill: C.bright }),
  ];
  return [
    el("path", {
      d: d(
        symmetric([
          ["M", 256, 132],
          ["L", 408, 44],
          ["L", 416, 286],
          ["C", 416, 378, 342, 440, 256, 482],
        ]),
      ),
      fill: "url(#ab-plume)",
      stroke: GOLD,
      "stroke-width": 12,
      "stroke-linejoin": "round",
    }),
    el("path", {
      d: d(
        symmetric([
          ["M", 256, 168],
          ["Q", 338, 150, 396, 70],
          ["Q", 390, 180, 334, 198],
          ["Q", 292, 204, 282, 244],
          ["L", 256, 262],
        ]),
      ),
      fill: GOLD,
    }),
    ...eye(180),
    ...eye(332),
    el("path", { d: d(poly([[256, 252], [288, 300], [256, 368]])), fill: C.bright }),
    el("path", { d: d(poly([[256, 252], [224, 300], [256, 368]])), fill: C.gold }),
    el("path", {
      d: "M196 390 L256 428 L316 390",
      fill: "none",
      stroke: GOLD,
      "stroke-width": 16,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
  ];
}

interface Artwork {
  width: number;
  height: number;
  nodes: SvgNode[];
}

function artwork(variant: LogoVariant, tone: LogoTone): Artwork {
  const ink = tone === "dark" ? GOLD : C.emerald;
  const clip = chestClip(...OWL_PLACEMENT);
  switch (variant) {
    case "emblem":
      return { width: 512, height: 512, nodes: [defs([clip]), ...medallion()] };
    case "mark":
      return { width: 512, height: 512, nodes: [defs(), ...mark()] };
    case "crest":
      return {
        width: 760,
        height: 760,
        nodes: [
          defs([clip]),
          el("g", { transform: "translate(124 22)" }, medallion()),
          ...divider(380, 584, 170),
          word("ATHENA BASTION", 380, 660, 38, 220, ink),
          el("path", {
            d: "M320 706 H440",
            fill: "none",
            stroke: C.gold,
            "stroke-width": 1.2,
            "stroke-linecap": "round",
          }),
        ],
      };
    case "lockup": {
      const capHeight = 78;
      const wide = wordUnits("BASTION", 200);
      const athenaTracking = (wide - wordUnits("ATHENA", 0)) / 5;
      const half = (wide * capHeight) / CINZEL_CAP_HEIGHT / 2;
      const cx = 430 + half;
      return {
        width: Math.round(430 + half * 2 + 50),
        height: 400,
        nodes: [
          defs([clip]),
          el("g", { transform: "translate(20.8 20.8) scale(0.7)" }, medallion()),
          word("ATHENA", cx, 174, capHeight, athenaTracking, ink),
          ...divider(cx, 200, half),
          word("BASTION", cx, 304, capHeight, 200, ink),
        ],
      };
    }
  }
}

export const LOGO_VARIANTS: { id: LogoVariant; name: string; note: string }[] = [
  { id: "emblem", name: "Primary Emblem", note: "Owl medallion with Greek key and olive branches" },
  { id: "crest", name: "Full Crest", note: "Medallion above the name, for covers and seals" },
  { id: "mark", name: "Monogram Mark", note: "Bold owl shield for icons and favicons" },
  { id: "lockup", name: "Horizontal Lockup", note: "Medallion beside the name, for headers" },
];

export function logoSize(variant: LogoVariant): { width: number; height: number } {
  const { width, height } = artwork(variant, "dark");
  return { width, height };
}

function tree(variant: LogoVariant, options: LogoOptions): Artwork {
  const tone = options.tone ?? "dark";
  const art = artwork(variant, tone);
  if (!options.background) return art;
  const backdrop = el("rect", {
    width: art.width,
    height: art.height,
    fill: tone === "dark" ? C.night : C.marble,
  });
  return { ...art, nodes: [art.nodes[0]!, backdrop, ...art.nodes.slice(1)] };
}

/* ---------------------------------------------------------- serialisers */

const camel = (name: string) => name.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());

function print(node: SvgNode, depth: number, jsx: boolean): string {
  const pad = "  ".repeat(depth);
  const attrs = Object.entries(node.attrs)
    .map(([k, v]) => ` ${jsx ? camel(k) : k}="${v}"`)
    .join("");
  if (node.children.length === 0) return `${pad}<${node.tag}${attrs} />`;
  const inner = node.children.map((c) => print(c, depth + 1, jsx)).join("\n");
  return `${pad}<${node.tag}${attrs}>\n${inner}\n${pad}</${node.tag}>`;
}

/** A standalone SVG file. */
export function buildSvg(variant: LogoVariant, options: LogoOptions = {}): string {
  const { width, height, nodes } = tree(variant, options);
  const body = nodes.map((n) => print(n, 1, false)).join("\n");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Athena Bastion">\n${body}\n</svg>\n`;
}

/** A React component, ready to save as AthenaOwlLogo.jsx. */
export function buildJsx(variant: LogoVariant, options: LogoOptions = {}): string {
  const { width, height, nodes } = tree(variant, options);
  const body = nodes.map((n) => print(n, 3, true)).join("\n");
  const ratio = Math.round((width / height) * 1000) / 1000;
  const widthExpr = ratio === 1 ? "size" : `Math.round(size * ${ratio})`;
  return `// Athena Bastion logo. \`size\` is the height in pixels.
export default function AthenaOwlLogo({ size = 64, title = "Athena Bastion", ...props }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 ${width} ${height}"
      width={${widthExpr}}
      height={size}
      role="img"
      aria-label={title}
      {...props}
    >
${body}
    </svg>
  );
}
`;
}
