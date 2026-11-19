import { createContext, useContext, useId, type ReactNode } from 'react';

/**
 * The drawing pieces of the docs site. Every diagram is inline SVG in the theme's own variables,
 * so it follows light and dark mode, inside a `<figure>` whose `<figcaption>` says in words what
 * the drawing shows: the drawing is `role="img"` with a short label, and a page puts nothing in
 * it that the caption and the text around it do not also say. A diagram keeps a minimum width and
 * scrolls sideways inside its own frame on a narrow screen, because text inside an SVG shrinks
 * with it and cannot wrap; labels are therefore short.
 *
 * This file is shared by every page, so the build puts it in the public shell. It holds shapes
 * only: every word a reader sees comes from the page that draws.
 */

/** The id of the arrowhead of the diagram being drawn: each diagram defines its own, so no id is on the page twice. */
const ArrowId = createContext('arrow');

const NODE_W = 172;
const NODE_H = 54;
const NODE_H_PLAIN = 38;

const INK = 'var(--ink)';
const MUTED = 'var(--ink-muted)';
const LINE = 'var(--line-strong)';

/**
 * A box of a diagram: a title and, optionally, one line under it, centered on `cx`. The tones
 * differ in outline as well as fill (heavier for an anchor, dashed for internal), never in color alone.
 */
export function Node({ cx, y, title, sub, tone = 'plain', w = NODE_W, h }: {
    cx: number; y: number; title: string; sub?: string; tone?: 'plain' | 'anchor' | 'internal' | 'leaf'; w?: number; h?: number;
}) {
    const height = h ?? (sub ? NODE_H : NODE_H_PLAIN);
    const stroke = tone === 'anchor' ? 'var(--accent)' : LINE;
    return (
        <g>
            <rect x={cx - w / 2} y={y} width={w} height={height} rx={6}
                fill={tone === 'leaf' ? 'var(--sunken)' : 'var(--raised)'} stroke={stroke}
                strokeWidth={tone === 'anchor' ? 2 : 1.25} strokeDasharray={tone === 'internal' ? '5 4' : undefined} />
            <text x={cx} y={sub ? y + 23 : y + height / 2 + 5} textAnchor="middle" fontSize={14} fontWeight={600} fill={INK}>{title}</text>
            {sub && <text x={cx} y={y + 41} textAnchor="middle" fontSize={11.5} fill={MUTED}>{sub}</text>}
        </g>
    );
}

/** A line from one shape to another, with an arrowhead at its end. Dashed for what is allowed but not advised, or for an answer. */
export function Edge({ d, dashed }: { d: string; dashed?: boolean }) {
    const arrow = useContext(ArrowId);
    return <path d={d} fill="none" stroke={MUTED} strokeWidth={1.5} strokeDasharray={dashed ? '5 4' : undefined} markerEnd={`url(#${arrow})`} />;
}

/** A few words beside a line: the answer a branch stands for, or what travels along it. */
export function Label({ x, y, children, anchor = 'middle' }: { x: number; y: number; children: string; anchor?: 'start' | 'middle' | 'end' }) {
    return <text x={x} y={y} textAnchor={anchor} fontSize={11.5} fill={MUTED}>{children}</text>;
}

/** A question of a flow: a diamond centered on (`cx`, `cy`), with up to two short lines of text. */
export function Decision({ cx, cy, title, sub, w = 190, h = 76 }: {
    cx: number; cy: number; title: string; sub?: string; w?: number; h?: number;
}) {
    const points = `${cx},${cy - h / 2} ${cx + w / 2},${cy} ${cx},${cy + h / 2} ${cx - w / 2},${cy}`;
    return (
        <g>
            <polygon points={points} fill="var(--raised)" stroke={LINE} strokeWidth={1.25} />
            <text x={cx} y={sub ? cy - 2 : cy + 5} textAnchor="middle" fontSize={13} fontWeight={600} fill={INK}>{title}</text>
            {sub && <text x={cx} y={cy + 14} textAnchor="middle" fontSize={11.5} fill={MUTED}>{sub}</text>}
        </g>
    );
}

/** A frame around the shapes that belong together, named at its top left. Draw it before what it holds. */
export function Group({ x, y, w, h, title, sub }: { x: number; y: number; w: number; h: number; title: string; sub?: string }) {
    return (
        <g>
            <rect x={x} y={y} width={w} height={h} rx={8} fill="none" stroke={LINE} strokeWidth={1.25} />
            <text x={x + 14} y={y + 22} fontSize={13} fontWeight={600} fill={INK}>{title}</text>
            {sub && <text x={x + 14} y={y + 39} fontSize={11.5} fill={MUTED}>{sub}</text>}
        </g>
    );
}

/** The frame of a diagram: the drawing with its accessible name, and the caption that says what it shows. */
export function Diagram({ label, width, height, minWidth, caption, children }: {
    label: string; width: number; height: number; minWidth: number; caption: ReactNode; children: ReactNode;
}) {
    const arrow = `arrow${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
    return (
        <figure className="mb-4">
            <div className="bg-sunken border border-line rounded p-3 overflow-x-auto">
                <svg role="img" aria-label={label} viewBox={`0 0 ${width} ${height}`} width="100%"
                    style={{ minWidth, maxWidth: width, display: 'block', margin: '0 auto', fontFamily: 'inherit' }}>
                    <defs>
                        <marker id={arrow} viewBox="0 0 10 10" refX={9} refY={5} markerWidth={7} markerHeight={7} orient="auto-start-reverse">
                            <path d="M0 0 L10 5 L0 10 z" fill={MUTED} />
                        </marker>
                    </defs>
                    <ArrowId.Provider value={arrow}>{children}</ArrowId.Provider>
                </svg>
            </div>
            <figcaption className="mt-2 text-sm text-ink-muted">{caption}</figcaption>
        </figure>
    );
}

/**
 * One row of a sequence diagram, top to bottom:
 * a message from one party to another (`reply` draws it dashed, as an answer),
 * something a party does on its own (`at`, `note`),
 * or a line across every party that names what follows (`divider`).
 * Parties are numbered from 0, left to right.
 */
export type SequenceStep =
    | { from: number; to: number; text: string; sub?: string; reply?: boolean }
    | { at: number; note: string; sub?: string }
    | { divider: string };

const SEQ_PAD = 16;
const SEQ_HEAD = 38;

function stepHeight(step: SequenceStep): number {
    if ('divider' in step) return 40;
    if ('note' in step) return step.sub ? 62 : 46;
    return step.sub ? 52 : 38;
}

/**
 * A sequence diagram: the parties across the top, each with a lifeline under it, and the steps
 * in order down the page. The layout is worked out from the steps, so a page lists what happens
 * and gives no coordinates. A message's text sits above its arrow, between the two lifelines:
 * keep it to what fits one column (about 34 characters at the default width).
 */
export function Sequence({ label, caption, actors, steps, colWidth = 250, minWidth }: {
    label: string; caption: ReactNode; actors: string[]; steps: SequenceStep[]; colWidth?: number; minWidth?: number;
}) {
    const width = SEQ_PAD * 2 + actors.length * colWidth;
    const xs = actors.map((_, i) => SEQ_PAD + colWidth / 2 + i * colWidth);
    let y = SEQ_PAD + SEQ_HEAD + 14;
    const rows = steps.map((step) => {
        const top = y;
        y += stepHeight(step);
        return { step, top };
    });
    const height = y + SEQ_PAD;

    return (
        <Diagram label={label} caption={caption} width={width} height={height} minWidth={minWidth ?? Math.min(width, 520)}>
            {xs.map((x, i) => (
                <g key={i}>
                    <line x1={x} y1={SEQ_PAD + SEQ_HEAD} x2={x} y2={height - SEQ_PAD} stroke={LINE} strokeWidth={1} strokeDasharray="3 4" />
                    <Node cx={x} y={SEQ_PAD} title={actors[i]} w={Math.min(colWidth - 40, 200)} />
                </g>
            ))}
            {rows.map(({ step, top }, i) => {
                if ('divider' in step) {
                    const textWidth = step.divider.length * 6.4 + 20;
                    return (
                        <g key={i}>
                            <line x1={SEQ_PAD} y1={top + 18} x2={width - SEQ_PAD} y2={top + 18} stroke={LINE} strokeWidth={1} />
                            <rect x={width / 2 - textWidth / 2} y={top + 8} width={textWidth} height={20} fill="var(--sunken)" />
                            <text x={width / 2} y={top + 22} textAnchor="middle" fontSize={11.5} fontWeight={600} fill={MUTED}>{step.divider}</text>
                        </g>
                    );
                }
                if ('note' in step) {
                    const w = colWidth - 22;
                    const h = step.sub ? 48 : 32;
                    const cx = xs[step.at];
                    return (
                        <g key={i}>
                            <rect x={cx - w / 2} y={top + 6} width={w} height={h} rx={4} fill="var(--raised)" stroke={LINE} strokeWidth={1} />
                            <text x={cx} y={top + 27} textAnchor="middle" fontSize={12.5} fill={INK}>{step.note}</text>
                            {step.sub && <text x={cx} y={top + 43} textAnchor="middle" fontSize={11.5} fill={MUTED}>{step.sub}</text>}
                        </g>
                    );
                }
                const x1 = xs[step.from];
                const x2 = xs[step.to];
                const mid = (x1 + x2) / 2;
                const lineY = top + (step.sub ? 42 : 28);
                return (
                    <g key={i}>
                        <text x={mid} y={top + 18} textAnchor="middle" fontSize={12.5} fontWeight={step.reply ? 400 : 600} fill={INK}>{step.text}</text>
                        {step.sub && <text x={mid} y={top + 34} textAnchor="middle" fontSize={11.5} fill={MUTED}>{step.sub}</text>}
                        <Edge d={`M${x1} ${lineY} H${x2}`} dashed={step.reply} />
                    </g>
                );
            })}
        </Diagram>
    );
}
