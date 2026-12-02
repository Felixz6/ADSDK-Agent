import { DeviceSelector } from '@/components/analysis/DeviceSelector'
import { DynamicReliabilityCard } from '@/components/analysis/DynamicReliabilityCard'
import type { DynamicModePolicy, FridaDiagnosticsResponse } from '@/types/api'
import { cn } from '@/utils'
import { MODE_COPY } from '@/utils/dynamicReliability'
import { NumberField, ToggleField } from './NewAnalysisFields'

export function DynamicOptionsSection({
  deviceId,
  onChangeDeviceId,
  packageName,
  dynamicPolicy,
  onChangeDynamicPolicy,
  diagnosticsData,
  diagnosticsPending,
  onRunDiagnostics,
  consentAfter,
  onChangeConsentAfter,
  timeoutSec,
  onChangeTimeoutSec,
  preSeconds,
  onChangePreSeconds,
  postSeconds,
  onChangePostSeconds,
  enableTraffic,
  onChangeEnableTraffic,
  enableUiStim,
  onChangeEnableUiStim,
  submitting,
}: {
  deviceId: string
  onChangeDeviceId: (value: string) => void
  packageName: string
  dynamicPolicy: DynamicModePolicy
  onChangeDynamicPolicy: (value: DynamicModePolicy) => void
  diagnosticsData: FridaDiagnosticsResponse | undefined
  diagnosticsPending: boolean
  onRunDiagnostics: (params: { deviceId: string; packageName?: string }) => void
  consentAfter: number
  onChangeConsentAfter: (value: number) => void
  timeoutSec: number
  onChangeTimeoutSec: (value: number) => void
  preSeconds: number
  onChangePreSeconds: (value: number) => void
  postSeconds: number
  onChangePostSeconds: (value: number) => void
  enableTraffic: boolean
  onChangeEnableTraffic: (value: boolean) => void
  enableUiStim: boolean
  onChangeEnableUiStim: (value: boolean) => void
  submitting: boolean
}) {
  return (
    <>
      <DeviceSelector value={deviceId} onChange={onChangeDeviceId} disabled={submitting} />

      <div className="flex flex-col gap-2">
        <span className="text-sm font-medium text-[var(--text-secondary)]">执行策略</span>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          {(
            Object.entries(MODE_COPY) as [DynamicModePolicy, { label: string; detail: string }][]
          ).map(([value, copy]) => (
            <button
              key={value}
              type="button"
              onClick={() => onChangeDynamicPolicy(value)}
              aria-pressed={dynamicPolicy === value}
              className={cn(
                'min-w-0 rounded-[12px] border p-3 text-left transition-colors',
                dynamicPolicy === value
                  ? 'border-[var(--border-active)] bg-[var(--accent-soft)]'
                  : 'border-[var(--hairline)] hover:bg-[var(--fill-hover)]',
              )}
            >
              <span className="text-sm font-medium text-[var(--text-primary)]">{copy.label}</span>
              <span className="mt-1 block text-xs leading-relaxed text-[var(--text-tertiary)]">
                {copy.detail}
              </span>
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <button
          type="button"
          disabled={!deviceId.trim() || diagnosticsPending}
          onClick={() =>
            onRunDiagnostics({
              deviceId: deviceId.trim(),
              packageName: packageName.trim() || undefined,
            })
          }
          className="control-button"
        >
          {diagnosticsPending ? '正在预检…' : '运行 Frida 预检'}
        </button>
        <span className="text-xs text-[var(--text-tertiary)]">
          预检按需执行；不会部署或启动服务。
        </span>
      </div>

      <DynamicReliabilityCard
        diagnostics={diagnosticsData}
        loading={diagnosticsPending}
        onRefresh={
          deviceId.trim()
            ? () =>
                onRunDiagnostics({
                  deviceId: deviceId.trim(),
                  packageName: packageName.trim() || undefined,
                })
            : undefined
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 pt-3 border-t border-[var(--hairline)]">
        <NumberField
          id="consentAfter"
          label="同意发生时长(秒)"
          hint="0-86400,用于划分同意前/后窗口"
          value={consentAfter}
          min={0}
          max={86400}
          onChange={onChangeConsentAfter}
          disabled={submitting}
        />
        <NumberField
          id="timeout"
          label="采集超时(秒)"
          hint="1-86400"
          value={timeoutSec}
          min={1}
          max={86400}
          onChange={onChangeTimeoutSec}
          disabled={submitting}
        />
        <NumberField
          id="pre"
          label="同意前窗口(秒)"
          hint="0-3600"
          value={preSeconds}
          min={0}
          max={3600}
          onChange={onChangePreSeconds}
          disabled={submitting}
        />
        <NumberField
          id="post"
          label="同意后窗口(秒)"
          hint="0-3600"
          value={postSeconds}
          min={0}
          max={3600}
          onChange={onChangePostSeconds}
          disabled={submitting}
        />
      </div>

      <div className="flex flex-col gap-2.5">
        <ToggleField
          id="traffic"
          label="采集网络流量"
          value={enableTraffic}
          onChange={onChangeEnableTraffic}
          disabled={submitting}
        />
        <ToggleField
          id="uistim"
          label="启用 UI 刺激(模拟点击)"
          value={enableUiStim}
          onChange={onChangeEnableUiStim}
          disabled={submitting}
        />
      </div>
    </>
  )
}
