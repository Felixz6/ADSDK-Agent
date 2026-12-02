import { Play } from 'lucide-react'
import { GlassCard } from '@/components/common/GlassCard'
import { type AnalysisMode } from '@/components/analysis/AnalysisModeSelector'
import type { DynamicModePolicy } from '@/types/api'
import type { AnalysisScope } from '@/types/tasks'
import { MODE_COPY } from '@/utils/dynamicReliability'
import { SummaryTable } from './NewAnalysisFields'

export function SubmitSummaryStep({
  mode,
  apkPath,
  isAI,
  isDynamic,
  objective,
  analysisScope,
  allowDynamic,
  allowNetwork,
  effectiveTokenBudget,
  aiAvailable,
  deviceId,
  packageName,
  dynamicPolicy,
  consentAfter,
  preSeconds,
  postSeconds,
  enableTraffic,
  enableUiStim,
  timeoutSec,
}: {
  mode: AnalysisMode
  apkPath: string
  isAI: boolean
  isDynamic: boolean
  objective: string
  analysisScope: AnalysisScope
  allowDynamic: boolean
  allowNetwork: boolean
  effectiveTokenBudget: number
  aiAvailable: boolean
  deviceId: string
  packageName: string
  dynamicPolicy: DynamicModePolicy
  consentAfter: number
  preSeconds: number
  postSeconds: number
  enableTraffic: boolean
  enableUiStim: boolean
  timeoutSec: number
}) {
  const modeLabel =
    mode === 'static'
      ? '静态分析'
      : mode === 'dynamic'
        ? '动态分析'
        : mode === 'ai'
          ? 'AI 编排分析'
          : '流量观测'

  const rows: [string, string][] = [
    ['分析模式', modeLabel],
    ['APK 路径', apkPath || '—'],
    ...(isAI
      ? ([
          ['分析目标', objective || '（未填写，使用默认目标）'],
          ['分析范围', analysisScope],
          ['允许动态分析', allowDynamic ? '是（已确认设备状态变更）' : '否'],
          ['允许网络采集', allowNetwork ? '是' : '否'],
          ['Token 预算', String(effectiveTokenBudget)],
          [
            'AI 可用性',
            aiAvailable ? '已启用并已配置' : '未启用或未配置（将使用确定性默认计划）',
          ],
        ] as [string, string][])
      : []),
    ...(isDynamic
      ? ([
          ['目标设备', deviceId || '默认'],
          ['包名', packageName || '—'],
          ['执行策略', MODE_COPY[dynamicPolicy].label],
          ['同意发生时长', `${consentAfter} 秒`],
          ['同意前/后窗口', `${preSeconds} / ${postSeconds} 秒`],
          ['采集流量', enableTraffic ? '是' : '否'],
          ['UI 刺激', enableUiStim ? '是' : '否'],
          ['采集超时', `${timeoutSec} 秒`],
        ] as [string, string][])
      : ([] as [string, string][])),
  ]

  return (
    <GlassCard padding="lg" highlight className="flex flex-col gap-4">
      <div className="flex items-center gap-2 text-[var(--text-primary)]">
        <Play size={17} />
        <h2 className="text-base font-semibold">确认并提交</h2>
      </div>
      <SummaryTable rows={rows} />
      <div className="rounded-[10px] border border-[var(--hairline)] bg-[var(--bg-soft)] px-3.5 py-2.5 text-xs text-[var(--text-secondary)] leading-relaxed">
        提交后将进入任务详情页；任务在后台运行，可实时查看真实步骤。
        动态任务会独占所选设备，离开页面不会中断分析。
      </div>
    </GlassCard>
  )
}
