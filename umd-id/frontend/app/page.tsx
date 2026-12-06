"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  Check,
  Fingerprint,
  KeyRound,
  Lock,
  Network,
  ScanFace,
  ShieldCheck,
  UserX,
  Webhook,
  Building2,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { cn } from "@/lib/utils";

/* ---------- Code samples (match @umd-id/sdk) ---------- */

const k = "text-neutral-500"; // keyword / punctuation
const s = "text-brand-300"; // string
const c = "text-neutral-600"; // comment
const f = "text-neutral-100"; // identifiers

function SignInSample() {
  return (
    <>
      <span className={k}>import</span> <span className={f}>{"{ UmdClient }"}</span> <span className={k}>from</span>{" "}
      <span className={s}>&quot;@umd-id/sdk&quot;</span>;{"\n\n"}
      <span className={k}>const</span> <span className={f}>umd</span> = <span className={k}>new</span>{" "}
      <span className={f}>UmdClient</span>({"{"}
      {"\n  "}baseUrl: <span className={s}>&quot;https://id.example.uz/api/v1&quot;</span>,
      {"\n  "}projectId: <span className={s}>&quot;acme-web&quot;</span>,{"\n"}
      {"}"});{"\n\n"}
      <span className={c}>{"// Face ID, Touch ID, Windows Hello, Android"}</span>
      {"\n"}
      <span className={k}>const</span> <span className={f}>session</span> = <span className={k}>await</span> umd.
      <span className={f}>loginWithPasskey</span>(<span className={s}>&quot;ali@acme.uz&quot;</span>);{"\n\n"}
      session.<span className={f}>accessToken</span>; <span className={c}>{"// eyJhbGciOiJFZERTQSIs…"}</span>
    </>
  );
}

function WebhookSample() {
  return (
    <>
      <span className={k}>import</span> <span className={f}>{"{ verifyAndParseWebhookEvent }"}</span>{" "}
      <span className={k}>from</span> <span className={s}>&quot;@umd-id/sdk&quot;</span>;{"\n\n"}
      app.<span className={f}>post</span>(<span className={s}>&quot;/webhooks/umd&quot;</span>, (req, res) =&gt; {"{"}
      {"\n  "}
      <span className={k}>const</span> <span className={f}>event</span> = <span className={f}>verifyAndParseWebhookEvent</span>({"{"}
      {"\n    "}payload: req.rawBody,
      {"\n    "}signatureHeader: req.<span className={f}>header</span>(<span className={s}>&quot;X-UMD-Signature&quot;</span>),
      {"\n    "}secret: process.env.<span className={f}>UMD_WEBHOOK_SECRET</span>,
      {"\n  "}
      {"}"});{"\n\n  "}
      <span className={k}>if</span> (event.type === <span className={s}>&quot;auth.login.succeeded&quot;</span>) {"{"}
      {"\n    "}audit.<span className={f}>record</span>(event.data);
      {"\n  }"}
      {"\n  "}res.<span className={f}>sendStatus</span>(<span className={s}>204</span>);{"\n"}
      {"}"});
    </>
  );
}

function CodeWindow({
  tabs,
  className,
}: {
  tabs: { name: string; body: React.ReactNode }[];
  className?: string;
}) {
  const [active, setActive] = useState(0);
  return (
    <div className={cn("overflow-hidden rounded-xl border border-line bg-surface-sunken shadow-2xl", className)}>
      <div className="flex items-center gap-1 border-b border-line bg-surface px-2">
        {tabs.map((tab, i) => (
          <button
            key={tab.name}
            type="button"
            onClick={() => setActive(i)}
            className={cn(
              "-mb-px border-b px-3 py-2.5 font-mono text-[12px] transition-colors",
              i === active ? "border-brand-400 text-fg" : "border-transparent text-fg-subtle hover:text-fg-muted"
            )}
          >
            {tab.name}
          </button>
        ))}
      </div>
      <pre className="overflow-x-auto p-5 font-mono text-[12.5px] leading-[1.7] text-neutral-400">
        <code>{tabs[active].body}</code>
      </pre>
    </div>
  );
}

/* ---------- Building blocks ---------- */

function SectionHeader({
  eyebrow,
  title,
  subtitle,
  className,
}: {
  eyebrow: string;
  title: string;
  subtitle?: string;
  className?: string;
}) {
  return (
    <div className={cn("max-w-2xl", className)}>
      <p className="eyebrow mb-3 text-brand-400">{eyebrow}</p>
      <h2 className="text-3xl font-bold tracking-[-0.03em] text-fg sm:text-[2.375rem] sm:leading-[1.1]">{title}</h2>
      {subtitle && <p className="mt-4 text-base leading-relaxed text-fg-muted">{subtitle}</p>}
    </div>
  );
}

function CheckList({ items }: { items: string[] }) {
  return (
    <ul className="space-y-2.5">
      {items.map((item) => (
        <li key={item} className="flex items-start gap-2.5 text-sm text-fg-muted">
          <Check className="mt-0.5 h-4 w-4 shrink-0 text-fg-subtle" strokeWidth={2.25} />
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}

const STANDARDS = ["FIDO2", "WebAuthn", "AES-256-GCM", "HMAC-SHA256", "OpenAPI 3", "JWT"];

/* ---------- Liveness diagram ----------
 * The parallax test in one picture: the eyes and mouth corners fix where a flat face
 * would put the nose (dashed ring). A real head puts it somewhere else. */

function LandmarkPanel({ label, depth }: { label: string; depth: boolean }) {
  const eyes: [number, number][] = [
    [86, 78],
    [150, 74],
  ];
  const mouth: [number, number][] = [
    [94, 142],
    [146, 139],
  ];
  const predicted: [number, number] = [121, 110];
  const nose: [number, number] = depth ? [152, 104] : predicted;
  const markerId = depth ? "arrow-depth" : "arrow-flat";
  return (
    <figure className="flex flex-col">
      <svg viewBox="48 14 150 184" className="mx-auto w-full max-w-[220px]" role="img" aria-label={label}>
        <defs>
          <marker id={markerId} viewBox="0 0 6 6" refX="5" refY="3" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M0,0 L6,3 L0,6 z" className="fill-brand-400" />
          </marker>
        </defs>
        <ellipse cx="122" cy="106" rx="66" ry="84" transform="rotate(-4 122 106)" className="fill-none stroke-line-strong" strokeWidth="1.25" />
        <polygon
          points={[eyes[0], eyes[1], mouth[1], mouth[0]].map((p) => p.join(",")).join(" ")}
          className="fill-neutral-500/[0.06] stroke-neutral-600"
          strokeWidth="1"
          strokeDasharray="3 4"
        />
        {[...eyes, ...mouth].map(([x, y]) => (
          <circle key={`${x}-${y}`} cx={x} cy={y} r="4" className="fill-neutral-300" />
        ))}
        <circle cx={predicted[0]} cy={predicted[1]} r="10" className="fill-none stroke-neutral-400" strokeWidth="1.5" strokeDasharray="2.5 2.5" />
        {depth && (
          <line
            x1={predicted[0] + 11}
            y1={predicted[1] - 1}
            x2={nose[0] - 8}
            y2={nose[1]}
            className="stroke-brand-400"
            strokeWidth="1.5"
            markerEnd={`url(#${markerId})`}
          />
        )}
        <circle cx={nose[0]} cy={nose[1]} r="5.5" className={depth ? "fill-brand-500" : "fill-neutral-300"} />
      </svg>
      <figcaption className="mt-3 flex items-center justify-between border-t border-line pt-3 text-xs">
        <span className="font-semibold text-fg">{label}</span>
        <span className={cn("font-mono", depth ? "text-emerald-300" : "text-red-300")}>{depth ? "PASS" : "FLAT"}</span>
      </figcaption>
    </figure>
  );
}

function LivenessDiagram({ t }: { t: (key: string) => string }) {
  return (
    <div className="surface rounded-2xl p-6">
      <div className="grid grid-cols-2 gap-6">
        <LandmarkPanel label={t("landing.liveness.real")} depth />
        <LandmarkPanel label={t("landing.liveness.photo")} depth={false} />
      </div>
      <div className="mt-5 flex flex-wrap gap-x-6 gap-y-2 text-[11px] text-fg-subtle">
        <span className="flex items-center gap-2">
          <span className="inline-block h-3 w-3 rounded-full border border-dashed border-neutral-500" />
          {t("landing.liveness.predicted")}
        </span>
        <span className="flex items-center gap-2">
          <span className="inline-block h-2.5 w-2.5 rounded-full bg-brand-500" />
          {t("landing.liveness.actual")}
        </span>
      </div>
    </div>
  );
}

/* ---------- Page ---------- */

export default function LandingPage() {
  const { t } = useTranslation();
  const list = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => t(`${prefix}.${i}`));

  const securityIcons = [Lock, KeyRound, Building2, Network, Webhook, UserX];

  return (
    <div className="flex flex-col">
      {/* Hero */}
      <section className="border-b border-line">
        <div className="page-container grid items-center gap-14 py-20 lg:grid-cols-[1.05fr_1fr] lg:py-28">
          <div>
            <p className="eyebrow mb-5 font-mono normal-case tracking-normal text-fg-muted">{t("landing.eyebrow")}</p>
            <h1 className="text-[2.5rem] font-bold leading-[1.04] tracking-[-0.035em] text-fg sm:text-6xl">
              {t("landing.title")}
            </h1>
            <p className="mt-6 max-w-xl text-lg leading-relaxed text-fg-muted">{t("landing.subtitle")}</p>

            <div className="mt-9 flex flex-col gap-3 sm:flex-row">
              <Link href="/register" className="btn btn-primary btn-lg">
                {t("landing.ctaPrimary")}
                <ArrowRight className="h-4 w-4" />
              </Link>
              <Link href="/dashboard/developer" className="btn btn-secondary btn-lg">
                {t("landing.ctaSecondary")}
              </Link>
            </div>

            <p className="mt-6 flex items-center gap-2 text-xs text-fg-subtle">
              <ShieldCheck className="h-3.5 w-3.5" />
              {t("landing.note")}
            </p>
          </div>

          <CodeWindow
            tabs={[
              { name: "sign-in.ts", body: <SignInSample /> },
              { name: "webhook.ts", body: <WebhookSample /> },
            ]}
          />
        </div>

        <div className="border-t border-line">
          <div className="page-container flex flex-wrap items-center gap-x-8 gap-y-2 py-5 font-mono text-xs text-fg-subtle">
            {STANDARDS.map((std) => (
              <span key={std}>{std}</span>
            ))}
          </div>
        </div>
      </section>

      {/* Methods */}
      <section id="features" className="scroll-mt-14 border-b border-line">
        <div className="page-container py-24">
          <SectionHeader
            eyebrow={t("landing.methodsEyebrow")}
            title={t("landing.methodsTitle")}
            subtitle={t("landing.methodsSubtitle")}
          />

          <div className="mt-14 grid gap-5 md:grid-cols-2">
            {[
              {
                icon: Fingerprint,
                title: t("landing.passkeyTitle"),
                body: t("landing.passkeyBody"),
                points: list("landing.passkeyPoints", 3),
              },
              {
                icon: ScanFace,
                title: t("landing.faceTitle"),
                body: t("landing.faceBody"),
                points: list("landing.facePoints", 3),
              },
            ].map((m) => (
              <div key={m.title} className="surface flex flex-col rounded-2xl p-7 sm:p-8">
                <div className="icon-tile h-10 w-10 text-fg">
                  <m.icon className="h-5 w-5" strokeWidth={1.75} />
                </div>
                <h3 className="mt-6 text-xl font-bold text-fg">{m.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-fg-muted">{m.body}</p>
                <div className="mt-6 border-t border-line pt-6">
                  <CheckList items={m.points} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Face liveness */}
      <section id="liveness" className="scroll-mt-14 border-b border-line">
        <div className="page-container grid items-center gap-14 py-24 lg:grid-cols-[1fr_1.05fr]">
          <div>
            <SectionHeader
              eyebrow={t("landing.liveness.eyebrow")}
              title={t("landing.liveness.title")}
              subtitle={t("landing.liveness.body")}
            />
            <dl className="mt-10 space-y-6">
              {[0, 1, 2].map((i) => (
                <div key={i} className="grid grid-cols-[2rem_1fr] gap-x-2">
                  <dt className="font-mono text-xs leading-6 text-brand-400">0{i + 1}</dt>
                  <dd>
                    <p className="text-sm font-semibold text-fg">{t(`landing.liveness.points.${i}.title`)}</p>
                    <p className="mt-1 text-sm leading-relaxed text-fg-muted">{t(`landing.liveness.points.${i}.body`)}</p>
                  </dd>
                </div>
              ))}
            </dl>
          </div>
          <div>
            <LivenessDiagram t={t} />
            <p className="mt-4 text-xs leading-relaxed text-fg-subtle">{t("landing.liveness.limits")}</p>
          </div>
        </div>
      </section>

      {/* Steps */}
      <section className="border-b border-line">
        <div className="page-container py-24">
          <SectionHeader eyebrow={t("landing.stepsEyebrow")} title={t("landing.stepsTitle")} />
          <ol className="mt-14 grid gap-10 md:grid-cols-3 md:gap-8">
            {[0, 1, 2].map((i) => (
              <li key={i} className="border-t border-line-strong pt-6">
                <span className="font-mono text-xs text-brand-400">0{i + 1}</span>
                <h3 className="mt-3 text-lg font-bold text-fg">{t(`landing.steps.${i}.title`)}</h3>
                <p className="mt-2 text-sm leading-relaxed text-fg-muted">{t(`landing.steps.${i}.body`)}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Security */}
      <section id="security" className="scroll-mt-14 border-b border-line">
        <div className="page-container py-24">
          <SectionHeader eyebrow={t("landing.securityEyebrow")} title={t("landing.securityTitle")} />
          <div className="mt-14 grid gap-px overflow-hidden rounded-2xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-3">
            {securityIcons.map((Icon, i) => (
              <div key={i} className="bg-background p-7">
                <Icon className="h-5 w-5 text-fg-muted" strokeWidth={1.75} />
                <h3 className="mt-5 text-base font-bold text-fg">{t(`landing.securityItems.${i}.title`)}</h3>
                <p className="mt-2 text-sm leading-relaxed text-fg-muted">{t(`landing.securityItems.${i}.body`)}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Developers */}
      <section id="developers" className="scroll-mt-14 border-b border-line">
        <div className="page-container grid items-center gap-14 py-24 lg:grid-cols-2">
          <div>
            <SectionHeader eyebrow={t("landing.devEyebrow")} title={t("landing.devTitle")} subtitle={t("landing.devBody")} />
            <div className="mt-8">
              <CheckList items={list("landing.devPoints", 4)} />
            </div>
            <Link href="/dashboard/developer" className="btn btn-secondary mt-9">
              {t("landing.devCta")}
              <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
          <CodeWindow tabs={[{ name: "webhook.ts", body: <WebhookSample /> }]} />
        </div>
      </section>

      {/* Plans */}
      <section id="pricing" className="scroll-mt-14 border-b border-line">
        <div className="page-container py-24">
          <SectionHeader
            eyebrow={t("landing.plansEyebrow")}
            title={t("landing.plansTitle")}
            subtitle={t("landing.plansSubtitle")}
          />
          <div className="mt-14 grid gap-5 md:grid-cols-2">
            {[
              {
                name: t("landing.portalName"),
                desc: t("landing.portalDesc"),
                points: list("landing.portalPoints", 3),
                cta: t("landing.portalCta"),
                href: "/register",
                primary: true,
              },
              {
                name: t("landing.apiName"),
                desc: t("landing.apiDesc"),
                points: list("landing.apiPoints", 3),
                cta: t("landing.apiCta"),
                href: "/dashboard/developer",
                primary: false,
              },
            ].map((p) => (
              <div
                key={p.name}
                className={cn(
                  "flex flex-col rounded-2xl border p-7 sm:p-8",
                  p.primary ? "border-line-strong bg-surface-raised" : "border-line bg-surface"
                )}
              >
                <h3 className="text-2xl font-bold text-fg">{p.name}</h3>
                <p className="mt-2 text-sm leading-relaxed text-fg-muted">{p.desc}</p>
                <div className="my-7 flex-1">
                  <CheckList items={p.points} />
                </div>
                <Link href={p.href} className={cn("btn btn-block", p.primary ? "btn-primary" : "btn-secondary")}>
                  {p.cta}
                </Link>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Closing CTA */}
      <section>
        <div className="page-container flex flex-col items-start justify-between gap-8 py-20 md:flex-row md:items-center">
          <div className="max-w-xl">
            <h2 className="text-3xl font-bold tracking-[-0.03em] text-fg">{t("landing.ctaTitle")}</h2>
            <p className="mt-3 text-base text-fg-muted">{t("landing.ctaBody")}</p>
          </div>
          <div className="flex gap-3">
            <Link href="/register" className="btn btn-primary btn-lg">
              {t("landing.ctaPrimary")}
            </Link>
            <Link href="/login" className="btn btn-ghost btn-lg">
              {t("nav.login")}
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
