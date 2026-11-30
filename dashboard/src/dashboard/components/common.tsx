// Shared page parts of the dashboard, built on web-kit's react-ui. Pages use these names; the
// markup underneath is kit.css (card, chip, stat, tbl, empty) plus the few local classes in styles.css.
import { Card, Chip, Field, Input, Stat, type Tone } from "@rcooler/react-ui";
import type { HTMLInputTypeAttribute, ReactNode } from "react";
import { severityTone, statusTone } from "../model/viewModels";
import { Spinner, UiIcon, type UiIconName } from "./UiIcon";

/** The legacy tone words of the view models mapped to the kit's tones; neutral has none. */
export function kitTone(tone: string | undefined): Tone | undefined {
  switch (tone) {
    case "critical":
    case "danger":
    case "bad":
      return "bad";
    case "warning":
    case "warn":
      return "warn";
    case "healthy":
    case "ok":
      return "ok";
    case "accent":
      return "accent";
    default:
      return undefined;
  }
}

/** The title row of a page: its name, what it shows, and the page's actions at the right. */
export function PageHeader({ actions, subtitle, title }: { actions?: ReactNode; subtitle?: ReactNode; title: ReactNode }) {
  return (
    <div className="hd page-head">
      <div className="grow">
        <h1 className="h1">{title}</h1>
        {subtitle !== undefined && <div className="mu">{subtitle}</div>}
      </div>
      {actions !== undefined && <div className="hd sp page-actions">{actions}</div>}
    </div>
  );
}

/** A titled card (kit .card with its title row). */
export function Panel({ action, children, className, title }: { action?: ReactNode; children: ReactNode; className?: string; title: ReactNode }) {
  return (
    <Card title={title} {...(action === undefined ? {} : { actions: action })} {...(className ? { className } : {})}>
      <div className="panel-body">{children}</div>
    </Card>
  );
}

/** One big number with its label and an optional line saying what it means. */
export function MetricCard({ label, note, tone, value }: { label: string; note?: ReactNode; tone?: string; value: number | string }) {
  const kit = kitTone(tone);
  return <Stat label={label} value={value} {...(note === undefined ? {} : { note })} {...(kit ? { tone: kit } : {})} />;
}

/** A label above a value, for the fact grids (`.facts`). */
export function MiniBlock({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="fact">
      <div className="mu sm">{label}</div>
      <div className="v">{value}</div>
    </div>
  );
}

/** A kit table that scrolls inside its box on narrow screens. */
export function ResponsiveTable({ caption, children }: { caption?: string; children: ReactNode }) {
  return (
    <div className="scroll">
      <table className="tbl">
        {caption && <caption className="sr">{caption}</caption>}
        {children}
      </table>
    </div>
  );
}

const severityLook: Record<string, { tone?: Tone; icon?: UiIconName }> = {
  critical: { tone: "bad", icon: "flame" },
  high: { tone: "bad" },
  medium: { tone: "warn" },
  low: {},
  info: { icon: "info" }
};

/** A finding's severity: the word always, critical red with a flame, high red, medium amber. */
export function SeverityPill({ value }: { value: string }) {
  const look = severityLook[severityTone(value)] ?? {};
  return (
    <Chip {...(look.tone ? { tone: look.tone } : {})}>
      {look.icon && <UiIcon name={look.icon} small />}
      {value}
    </Chip>
  );
}

/** A state word as a chip, coloured by the view models' tone; "New" in the accent colour. */
export function StatusPill({ icon, tone, value }: { icon?: UiIconName; tone?: string; value: string }) {
  const kit = value.toLowerCase() === "new" && tone === undefined ? "accent" : kitTone(tone ?? statusTone(value));
  return (
    <Chip {...(kit ? { tone: kit } : {})}>
      {icon && <UiIcon name={icon} small />}
      {value}
    </Chip>
  );
}

/** What a list or panel shows when it has nothing; `danger` marks a failure. */
export function EmptyState({
  action,
  description,
  title,
  tone = "neutral"
}: {
  action?: ReactNode;
  description?: string;
  title: string;
  tone?: "neutral" | "warning" | "danger";
}) {
  return (
    <div className={`empty${tone === "neutral" ? "" : ` empty-${tone}`}`}>
      <div className="b">{title}</div>
      {description && <div className="sm">{description}</div>}
      {action}
    </div>
  );
}

/** A message in the page flow: a failure (role alert) or a success (role status). */
export function Notice({ children, tone }: { children: ReactNode; tone: "bad" | "ok" | "warn" }) {
  const icon: UiIconName = tone === "ok" ? "check" : "warning";
  return (
    <div className={`notice ${tone === "bad" ? "bd" : tone === "warn" ? "wr" : "ok"}`} role={tone === "ok" ? "status" : "alert"}>
      <UiIcon name={icon} />
      <div className="grow">{children}</div>
    </div>
  );
}

export function InlineAlert({ message }: { message: string }) {
  return <Notice tone="bad">{message}</Notice>;
}

export function InlineSuccess({ message }: { message: string }) {
  return <Notice tone="ok">{message}</Notice>;
}

export function ErrorState({ message, title = "Could not load data" }: { message: string; title?: string }) {
  return <EmptyState description={message} title={title} tone="danger" />;
}

export function LoadingBlock({ title = "Loading" }: { title?: string }) {
  return (
    <div className="empty loading" role="status">
      <Spinner />
      <span className="b">{title}</span>
    </div>
  );
}

/** A labelled text field (kit .fld with .in). */
export function TextInput({
  autoComplete,
  label,
  onChange,
  placeholder,
  required,
  type,
  value
}: {
  autoComplete?: string;
  label: string;
  onChange: (value: string) => void;
  placeholder?: string;
  required?: boolean;
  type?: HTMLInputTypeAttribute;
  value: string;
}) {
  return (
    <Field label={label}>
      {(control) => (
        <Input
          {...control}
          autoComplete={autoComplete}
          placeholder={placeholder}
          required={required}
          type={type}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </Field>
  );
}
