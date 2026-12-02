import { Lock } from 'lucide-react'
import { cn } from '@/utils'

export function GroupTitle({ title }: { title: string }) {
  return (
    <p className="text-xs font-semibold tracking-wide text-[var(--text-tertiary)]">{title}</p>
  )
}

export function LockHint() {
  return (
    <span className="ml-1.5 inline-flex items-center gap-0.5 text-[var(--text-tertiary)] font-normal">
      <Lock size={10} /> 该字段由环境变量管理
    </span>
  )
}

export function TextField({
  id,
  label,
  value,
  locked,
  error,
  hint,
  placeholder,
  onChange,
}: {
  id: string
  label: string
  value: string
  locked?: boolean
  error?: string
  hint?: string
  placeholder?: string
  onChange: (v: string) => void
}) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label htmlFor={id} className="text-xs font-medium text-[var(--text-secondary)]">
        {label}
        {locked && <LockHint />}
      </label>
      <input
        id={id}
        type="text"
        value={value}
        disabled={locked}
        placeholder={placeholder}
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
        className={cn(
          'control-input w-full min-w-0',
          error && 'border-[var(--danger)] focus:border-[var(--danger)]',
          locked && 'opacity-50 cursor-not-allowed',
        )}
      />
      {error && <span className="text-xs text-[var(--danger)]">{error}</span>}
      {hint && !error && <span className="text-xs text-[var(--text-tertiary)]">{hint}</span>}
    </div>
  )
}

export function NumberField({
  id,
  label,
  value,
  range,
  locked,
  error,
  onChange,
}: {
  id: string
  label: string
  value: number
  range: [number, number]
  locked?: boolean
  error?: string
  onChange: (v: number) => void
}) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label htmlFor={id} className="text-xs font-medium text-[var(--text-secondary)]">
        {label}
        {locked && <LockHint />}
      </label>
      <input
        id={id}
        type="number"
        inputMode="numeric"
        min={range[0]}
        max={range[1]}
        step={1}
        value={Number.isFinite(value) ? value : ''}
        disabled={locked}
        onChange={(e) => onChange(Number(e.target.value))}
        className={cn(
          'control-input w-full min-w-0 tabular-nums',
          error && 'border-[var(--danger)] focus:border-[var(--danger)]',
          locked && 'opacity-50 cursor-not-allowed',
        )}
      />
      {error && <span className="text-xs text-[var(--danger)]">{error}</span>}
    </div>
  )
}

export function SelectField({
  id,
  label,
  value,
  locked,
  options,
  onChange,
}: {
  id: string
  label: string
  value: string
  locked?: boolean
  options: { value: string; label: string }[]
  onChange: (v: string) => void
}) {
  return (
    <div className="flex flex-col gap-1.5 min-w-0">
      <label htmlFor={id} className="text-xs font-medium text-[var(--text-secondary)]">
        {label}
        {locked && <LockHint />}
      </label>
      <select
        id={id}
        value={value}
        disabled={locked}
        onChange={(e) => onChange(e.target.value)}
        className={cn(
          'control-input w-full min-w-0',
          locked && 'opacity-50 cursor-not-allowed',
        )}
      >
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  )
}

export function CheckboxField({
  id,
  label,
  checked,
  locked,
  onChange,
}: {
  id: string
  label: string
  checked: boolean
  locked?: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={locked}
        onChange={(e) => onChange(e.target.checked)}
        className={cn(
          'h-4 w-4 shrink-0 rounded accent-[var(--text-primary)]',
          locked && 'opacity-50 cursor-not-allowed',
        )}
      />
      <label htmlFor={id} className="text-sm text-[var(--text-primary)] min-w-0 cursor-pointer">
        {label}
        {locked && <LockHint />}
      </label>
    </div>
  )
}
