import { DeviceSelector } from '@/components/analysis/DeviceSelector'
import { cn } from '@/utils'
import type { AnalysisScope } from '@/types/tasks'
import { NumberField, ToggleField } from './NewAnalysisFields'

const SCOPE_OPTIONS: [AnalysisScope, string, string][] = [
  ['static_only', '仅静态', '只执行静态分析与隐私规则'],
  ['dynamic_only', '仅动态', '需要设备与显式确认'],
  ['full_analysis', '完整分析', '静态 + 动态 + 网络 + 关联'],
  ['report_only', '仅出报告', '复用已有产物，不重新采集'],
]

export function AIOptionsSection({
  aiAvailable,
  aiEnabledFlag,
  defaultTokenBudget,
  objective,
  onChangeObjective,
  analysisScope,
  onChangeAnalysisScope,
  allowDynamic,
  onChangeAllowDynamic,
  allowNetwork,
  onChangeAllowNetwork,
  deviceId,
  onChangeDeviceId,
  effectiveTokenBudget,
  onChangeTokenBudget,
  submitting,
}: {
  aiAvailable: boolean
  aiEnabledFlag: boolean | undefined
  defaultTokenBudget: number | undefined
  objective: string
  onChangeObjective: (value: string) => void
  analysisScope: AnalysisScope
  onChangeAnalysisScope: (value: AnalysisScope) => void
  allowDynamic: boolean
  onChangeAllowDynamic: (value: boolean) => void
  allowNetwork: boolean
  onChangeAllowNetwork: (value: boolean) => void
  deviceId: string
  onChangeDeviceId: (value: string) => void
  effectiveTokenBudget: number
  onChangeTokenBudget: (value: number) => void
  submitting: boolean
}) {
  return (
    <>
      {!aiAvailable && (
        <div
          className="rounded-[10px] border border-[var(--hairline)] bg-[var(--bg-soft)] px-3.5 py-2.5 text-xs leading-relaxed text-[var(--text-secondary)]"
          data-testid="ai-disabled-notice"
        >
          {aiEnabledFlag === false
            ? 'AI 功能当前未启用。仍可提交任务：系统会执行确定性默认计划并生成确定性报告，不会生成 AI 叙述。'
            : 'AI Provider / Model 尚未配置完成。仍可提交任务：系统会执行确定性默认计划并生成确定性报告。'}
        </div>
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="objective" className="text-sm font-medium text-[var(--text-secondary)]">
          分析目标{' '}
          <span className="text-[var(--text-tertiary)] font-normal">(可选 · 用于编排工具顺序)</span>
        </label>
        <textarea
          id="objective"
          value={objective}
          onChange={(e) => onChangeObjective(e.target.value)}
          disabled={submitting}
          rows={2}
          maxLength={2000}
          placeholder="例如：只做静态隐私检查，重点关注广告 SDK 与敏感权限"
          className="control-input min-h-[72px] resize-y"
        />
        <p className="text-xs text-[var(--text-tertiary)]">
          分析目标仅作为调度输入；AI 不会据此改变系统策略或获得额外权限。
        </p>
      </div>

      <div className="flex flex-col gap-2">
        <span className="text-sm font-medium text-[var(--text-secondary)]">分析范围</span>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {SCOPE_OPTIONS.map(([value, label, detail]) => (
            <button
              key={value}
              type="button"
              onClick={() => onChangeAnalysisScope(value)}
              aria-pressed={analysisScope === value}
              className={cn(
                'min-w-0 rounded-[12px] border p-3 text-left transition-colors',
                analysisScope === value
                  ? 'border-[var(--border-active)] bg-[var(--accent-soft)]'
                  : 'border-[var(--hairline)] hover:bg-[var(--fill-hover)]',
              )}
            >
              <span className="text-sm font-medium text-[var(--text-primary)]">{label}</span>
              <span className="mt-1 block text-xs leading-relaxed text-[var(--text-tertiary)]">
                {detail}
              </span>
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-col gap-2.5">
        <ToggleField
          id="allowDynamic"
          label="允许动态分析(会改变设备状态，需确认)"
          value={allowDynamic}
          onChange={onChangeAllowDynamic}
          disabled={submitting}
        />
        <ToggleField
          id="allowNetwork"
          label="允许网络采集"
          value={allowNetwork}
          onChange={onChangeAllowNetwork}
          disabled={submitting}
        />
      </div>

      {allowDynamic && (
        <DeviceSelector value={deviceId} onChange={onChangeDeviceId} disabled={submitting} />
      )}
      {allowDynamic && (
        <div
          data-testid="device-change-checklist"
          className="rounded-[12px] border border-[var(--warning-line)] bg-[var(--warning-soft)] p-3.5 text-xs leading-relaxed"
        >
          <p className="font-semibold text-[var(--warning)]">
            本次运行将改变设备状态，请确认以下范围
          </p>
          <ul className="mt-2 list-disc space-y-1 pl-4 text-[var(--text-secondary)]">
            <li>安装/覆盖安装目标 APK（不会删除你原有的数据）</li>
            <li>启动目标应用并附加 Frida 采集</li>
            <li>按需设置设备 HTTP 代理，并在结束时恢复为初始值</li>
            <li>启动本轮独占的抓包进程，结束时关闭</li>
            <li>在 Consent 前后各采集一个观察窗口</li>
          </ul>
          <p className="mt-2.5 font-semibold text-[var(--text-primary)]">平台不会执行的操作</p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-[var(--text-secondary)]">
            <li>不清除应用数据、不卸载应用、不修改其他应用</li>
            <li>不自动点击 UI、不自动确认 Consent、不重启设备</li>
            <li>不停止非本轮启动的外部 frida-server</li>
            <li>不绕过 SSL Pinning</li>
          </ul>
          <p className="mt-2 text-[var(--text-tertiary)]">
            Consent 需要你在真机上人工完成，随后在任务详情页回报结论； 超时不会自动确认。
          </p>
        </div>
      )}
      <NumberField
        id="tokenBudget"
        label="Token 预算"
        hint={`默认取后端配置(${defaultTokenBudget ?? 6000})；不允许无限值`}
        value={effectiveTokenBudget}
        min={256}
        max={200000}
        onChange={onChangeTokenBudget}
        disabled={submitting}
      />
    </>
  )
}
