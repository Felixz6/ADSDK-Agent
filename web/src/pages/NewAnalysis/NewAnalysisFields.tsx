import { Check } from 'lucide-react'
import { cn } from '@/utils'
import { STEPS } from './useNewAnalysisWizard'

export function Stepper({ current }: { current: number }) {
  return (
    <ol className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--hairline)] rounded-[var(--radius-glass)] border border-[var(--hairline)] bg-[var(--bg-panel)] overflow-hidden">
      {STEPS.map((s, i) => {
        const done = i < current
        const active = i === current
        return (
          <li
            key={s.key}
            className={cn(
              'flex items-center gap-2.5 px-3.5 py-2.5 text-xs transition-colors',
              active && 'bg-[var(--bg-soft)] font-semibold text-[var(--text-primary)]',
              done && 'text-[var(--text-secondary)]',
              !active && !done && 'text-[var(--text-tertiary)]',
            )}
          >
            <span
              className={cn(
                'w-5 h-5 shrink-0 rounded-full flex items-center justify-center text-[11px] font-semibold tabular-nums',
                active
                  ? 'bg-[var(--accent-blue)] text-[var(--text-on-accent)]'
                  : done
                    ? 'bg-[var(--success-soft)] text-[var(--success)]'
                    : 'bg-[var(--fill-quiet)] text-[var(--text-tertiary)]',
              )}
            >
              {done ? <Check size={12} strokeWidth={2.5} /> : i + 1}
            </span>
            <span className="truncate">{s.title}</span>
          </li>
        )
      })}
    </ol>
  )
}

export function NumberField({
  id,
  label,
  hint,
  value,
  min,
  max,
  onChange,
  disabled,
}: {
  id: string
  label: string
  hint?: string
  value: number
  min: number
  max: number
  onChange: (v: number) => void
  disabled?: boolean
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-sm font-medium text-[var(--text-secondary)]">
        {label}
      </label>
      <input
        id={id}
        type="number"
        value={value}
        min={min}
        max={max}
        disabled={disabled}
        onChange={(e) => onChange(Number(e.target.value))}
        className="control-input tabular-nums"
      />
      {hint && <p className="text-xs text-[var(--text-tertiary)]">{hint}</p>}
    </div>
  )
}

export function ToggleField({
  id,
  label,
  value,
  onChange,
  disabled,
}: {
  id: string
  label: string
  value: boolean
  onChange: (v: boolean) => void
  disabled?: boolean
}) {
  return (
    <label
      htmlFor={id}
      className="flex items-center justify-between gap-3 rounded-[12px] border border-[var(--hairline)] bg-[var(--bg-soft)] px-3.5 py-2.5 cursor-pointer hover:border-[var(--border-active)]/40 transition-colors"
    >
      <span className="text-sm text-[var(--text-primary)]">{label}</span>
      <button
        type="button"
        id={id}
        role="switch"
        aria-checked={value}
        disabled={disabled}
        onClick={() => onChange(!value)}
        className={cn(
          'relative w-10 h-6 shrink-0 rounded-full transition-colors',
          value ? 'bg-[var(--accent-blue)]' : 'bg-[var(--hairline)]',
          disabled && 'opacity-50 cursor-not-allowed',
        )}
      >
        <span
          className={cn(
            'absolute top-0.5 left-0.5 w-5 h-5 rounded-full transition-transform shadow-sm',
            value
              ? 'translate-x-4 bg-[var(--text-on-accent)]'
              : 'translate-x-0 bg-[var(--bg-panel)]',
          )}
        />
      </button>
    </label>
  )
}

export function SummaryTable({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="divide-y divide-[var(--hairline)] border-t border-b border-[var(--hairline)]">
      {rows.map(([k, v]) => (
        <div key={k} className="flex items-start justify-between gap-4 py-2.5">
          <dt className="text-xs font-medium text-[var(--text-tertiary)] shrink-0 pt-0.5">{k}</dt>
          <dd className="text-sm text-[var(--text-primary)] text-right break-all tabular-nums">
            {v}
          </dd>
        </div>
      ))}
    </dl>
  )
}
