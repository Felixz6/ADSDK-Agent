import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { type AnalysisMode } from '@/components/analysis/AnalysisModeSelector'
import { useAIStatus, useCreateTask } from '@/hooks/useTasks'
import { useFridaDiagnostics } from '@/hooks/useApi'
import { useUIStore } from '@/stores/uiStore'
import type { DynamicModePolicy } from '@/types/api'
import type { AnalysisScope } from '@/types/tasks'

const RECENT_APK_KEY = 'adsdk-agent:recent-apk-path'

export const STEPS = [
  { key: 'mode', title: '选择模式' },
  { key: 'input', title: '提交输入' },
  { key: 'options', title: '配置参数' },
  { key: 'submit', title: '确认提交' },
] as const

export type StepKey = (typeof STEPS)[number]['key']

export function useNewAnalysisWizard() {
  const navigate = useNavigate()
  const pushToast = useUIStore((s) => s.pushToast)

  const [step, setStep] = useState<StepKey>('mode')
  const [mode, setMode] = useState<AnalysisMode>('static')
  const [apkPath, setApkPath] = useState(() =>
    import.meta.env.DEV ? (localStorage.getItem(RECENT_APK_KEY) ?? '') : '',
  )
  const [packageName, setPackageName] = useState('')
  const [deviceId, setDeviceId] = useState('')
  const [consentAfter, setConsentAfter] = useState<number>(20)
  const [preSeconds, setPreSeconds] = useState<number>(10)
  const [postSeconds, setPostSeconds] = useState<number>(10)
  const [enableTraffic, setEnableTraffic] = useState(true)
  const [enableUiStim, setEnableUiStim] = useState(false)
  const [timeoutSec, setTimeoutSec] = useState(300)
  const [dynamicPolicy, setDynamicPolicy] = useState<DynamicModePolicy>('balanced')
  // AI 编排分析(M6A)
  const [objective, setObjective] = useState('')
  const [analysisScope, setAnalysisScope] = useState<AnalysisScope>('static_only')
  const [allowDynamic, setAllowDynamic] = useState(false)
  const [allowNetwork, setAllowNetwork] = useState(false)
  const [tokenBudget, setTokenBudget] = useState<number | null>(null)

  const createMut = useCreateTask()
  const diagnostics = useFridaDiagnostics()
  const aiStatus = useAIStatus()
  const submitting = createMut.isPending

  const stepIndex = STEPS.findIndex((s) => s.key === step)
  const isAI = mode === 'ai'
  const isDynamic = !isAI && (mode === 'dynamic' || mode === 'traffic')
  const canFromInput = apkPath.trim().toLowerCase().endsWith('.apk')
  // 默认预算来自后端配置,不允许无限值。
  const effectiveTokenBudget = tokenBudget ?? aiStatus.data?.default_token_budget ?? 6000
  const aiAvailable = Boolean(aiStatus.data?.enabled && aiStatus.data?.configured)

  function goNext() {
    const i = Math.min(stepIndex + 1, STEPS.length - 1)
    setStep(STEPS[i].key)
  }

  function goPrev() {
    const i = Math.max(stepIndex - 1, 0)
    setStep(STEPS[i].key)
  }

  async function handleSubmit() {
    if (!canFromInput) {
      pushToast({ kind: 'warning', message: '请填写有效的 APK 路径。', duration: 3500 })
      return
    }
    const kind = isAI ? 'ai_orchestrated' : isDynamic ? 'dynamic' : 'static'
    if (kind === 'dynamic' && !deviceId.trim()) {
      pushToast({ kind: 'warning', message: '动态任务必须显式选择在线设备。', duration: 4000 })
      return
    }
    if (kind === 'dynamic' && diagnostics.data?.overall_status === 'blocked') {
      pushToast({
        kind: 'warning',
        message: 'Frida 预检存在阻塞项，请先进入环境检测查看修复建议。',
        duration: 5000,
      })
      return
    }
    if (kind === 'ai_orchestrated' && allowDynamic && !deviceId.trim()) {
      pushToast({
        kind: 'warning',
        message: '允许动态分析时必须显式选择在线设备。',
        duration: 4000,
      })
      return
    }
    try {
      const task = await createMut.mutateAsync(
        kind === 'static'
          ? { task_type: 'static', apk_path: apkPath.trim() }
          : kind === 'ai_orchestrated'
            ? {
                task_type: 'ai_orchestrated',
                apk_path: apkPath.trim(),
                package_name: packageName.trim() || undefined,
                device_id: allowDynamic ? deviceId.trim() : undefined,
                objective: objective.trim() || undefined,
                analysis_scope: analysisScope,
                allow_dynamic: allowDynamic,
                allow_network: allowNetwork,
                token_budget: effectiveTokenBudget,
                // 允许动态时显式确认设备状态变更类工具,否则后端会阻塞该工具。
                confirmed_tools: allowDynamic ? ['dynamic_analysis'] : [],
              }
            : {
                task_type: 'dynamic',
                apk_path: apkPath.trim(),
                package_name: packageName.trim() || undefined,
                device_id: deviceId.trim(),
                consent_after_seconds: consentAfter,
                pre_consent_seconds: preSeconds,
                post_consent_seconds: postSeconds,
                enable_traffic: enableTraffic,
                enable_ui_stimulation: enableUiStim,
                collection_timeout_seconds: timeoutSec,
                dynamic_mode_policy: dynamicPolicy,
              },
      )
      if (import.meta.env.DEV) localStorage.setItem(RECENT_APK_KEY, apkPath.trim())
      pushToast({ kind: 'success', message: '任务已进入后台队列。', duration: 3500 })
      navigate(`/tasks/${task.id}`)
    } catch (err) {
      const e = err as { message?: string; code?: string | null; unreachable?: boolean }
      pushToast({
        kind: 'error',
        message: e.message ?? '提交失败',
        duration: 6000,
      })
    }
  }

  return {
    step,
    stepIndex,
    mode,
    setMode,
    apkPath,
    setApkPath,
    packageName,
    setPackageName,
    deviceId,
    setDeviceId,
    consentAfter,
    setConsentAfter,
    preSeconds,
    setPreSeconds,
    postSeconds,
    setPostSeconds,
    enableTraffic,
    setEnableTraffic,
    enableUiStim,
    setEnableUiStim,
    timeoutSec,
    setTimeoutSec,
    dynamicPolicy,
    setDynamicPolicy,
    objective,
    setObjective,
    analysisScope,
    setAnalysisScope,
    allowDynamic,
    setAllowDynamic,
    allowNetwork,
    setAllowNetwork,
    setTokenBudget,
    diagnostics,
    aiStatus,
    submitting,
    isAI,
    isDynamic,
    canFromInput,
    effectiveTokenBudget,
    aiAvailable,
    goNext,
    goPrev,
    handleSubmit,
  }
}
