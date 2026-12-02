import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useUIStore } from '@/stores/uiStore'
import {
  deleteLocalAIKey,
  getAISettings,
  testAISettings,
  updateAISettings,
} from '@/api/aiSettings'
import type {
  AISettingsResponse,
  AISettingsSaveRequest,
  AISettingsTestResponse,
} from '@/types/aiSettings'
import type { ApiError } from '@/api/client'
import {
  toFormState,
  validateAISettingsForm,
  type FormState,
  type Phase,
} from './aiSettingsForm'

export function useAISettingsForm() {
  const pushToast = useUIStore((s) => s.pushToast)
  const [server, setServer] = useState<AISettingsResponse | null>(null)
  const [form, setForm] = useState<FormState | null>(null)
  const [phase, setPhase] = useState<Phase>('loading')
  const [loadError, setLoadError] = useState<string | null>(null)
  const [errorCode, setErrorCode] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<AISettingsTestResponse | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)

  // API Key 只存在于本地 state —— 不进任何持久化,不回填,卸载即清除。
  const [apiKeyInput, setApiKeyInput] = useState('')
  const [showKey, setShowKey] = useState(false)

  const mounted = useRef(true)

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await getAISettings(signal)
      if (!mounted.current) return
      setServer(data)
      setForm(toFormState(data))
      setPhase('idle')
      setLoadError(null)
    } catch (err) {
      if (!mounted.current) return
      const apiErr = err as ApiError
      setPhase('error')
      setLoadError(apiErr.message ?? '读取 AI 配置失败。')
      setErrorCode(apiErr.code ?? null)
    }
  }, [])

  useEffect(() => {
    mounted.current = true
    const controller = new AbortController()
    void load(controller.signal)
    return () => {
      mounted.current = false
      controller.abort()
      // 卸载时清除 Key 输入态,确保密钥不会在内存中残留于任何全局位置。
      setApiKeyInput('')
      setShowKey(false)
    }
  }, [load])

  const locked = useMemo(() => new Set(server?.locked_fields ?? []), [server])
  const envKeyManaged = server?.api_key_source === 'environment'

  const errors = useMemo(() => (form ? validateAISettingsForm(form) : {}), [form])
  const hasErrors = Object.keys(errors).length > 0

  const dirty = useMemo(() => {
    if (!server || !form) return false
    const base = toFormState(server)
    const changedFields = (Object.keys(base) as (keyof FormState)[]).some(
      (k) => base[k] !== form[k],
    )
    return changedFields || apiKeyInput.length > 0
  }, [server, form, apiKeyInput])

  const busy = phase === 'saving' || phase === 'testing' || phase === 'deleting_key'

  function update<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((prev) => (prev ? { ...prev, [key]: value } : prev))
    setPhase((p) => (p === 'saved' ? 'idle' : p))
  }

  async function handleSave() {
    if (!form || busy || hasErrors || !dirty) return
    setPhase('saving')
    setErrorCode(null)
    try {
      // 仅提交未被环境变量锁定的字段;锁定字段由后端忽略,这里也不发送,
      // 避免给用户「本地能覆盖环境变量」的错觉。
      const payload: AISettingsSaveRequest = {}
      const entries = Object.entries(form) as [keyof FormState, unknown][]
      for (const [key, value] of entries) {
        if (locked.has(key)) continue
        ;(payload as Record<string, unknown>)[key] = value
      }
      // 空字符串表示「保持不变」,后端不会据此删除 Key;仅在用户实际输入时提交。
      if (apiKeyInput) payload.api_key = apiKeyInput
      const saved = await updateAISettings(payload)
      if (!mounted.current) return
      setServer(saved)
      setForm(toFormState(saved))
      // 保存成功后立刻清空 Key 输入,避免密钥停留在 DOM/内存中。
      setApiKeyInput('')
      setShowKey(false)
      setPhase('saved')
      pushToast({ kind: 'success', message: 'AI 配置已保存到本机后端。', duration: 2500 })
    } catch (err) {
      if (!mounted.current) return
      const apiErr = err as ApiError
      setPhase('error')
      setLoadError(apiErr.message ?? '保存失败。')
      setErrorCode(apiErr.code ?? null)
      pushToast({ kind: 'error', message: apiErr.message ?? 'AI 配置保存失败。', duration: 3500 })
    }
  }

  async function handleTest() {
    if (!form || busy) return
    setPhase('testing')
    setTestResult(null)
    setErrorCode(null)
    try {
      const result = await testAISettings({
        provider: form.provider,
        base_url: form.base_url,
        model: form.model,
        timeout_seconds: form.timeout_seconds,
        // 临时 Key 仅本次请求使用,后端不保存、不缓存、不写日志。
        ...(apiKeyInput ? { api_key: apiKeyInput } : {}),
      })
      if (!mounted.current) return
      setTestResult(result)
      setPhase('idle')
    } catch (err) {
      if (!mounted.current) return
      const apiErr = err as ApiError
      setPhase('error')
      setLoadError(apiErr.message ?? '测试连接失败。')
      setErrorCode(apiErr.code ?? null)
    }
  }

  async function handleDeleteKey() {
    setConfirmDelete(false)
    if (busy) return
    setPhase('deleting_key')
    try {
      const result = await deleteLocalAIKey()
      if (!mounted.current) return
      setServer((prev) =>
        prev
          ? {
              ...prev,
              api_key_configured: result.api_key_configured,
              api_key_source: result.api_key_source,
            }
          : prev,
      )
      setApiKeyInput('')
      setPhase('idle')
      pushToast({ kind: 'success', message: '已删除本机保存的 API Key。', duration: 2500 })
    } catch (err) {
      if (!mounted.current) return
      const apiErr = err as ApiError
      setPhase('error')
      setLoadError(apiErr.message ?? '删除失败。')
      setErrorCode(apiErr.code ?? null)
    }
  }

  function handleReset() {
    if (!server) return
    setForm(toFormState(server))
    setApiKeyInput('')
    setShowKey(false)
    setTestResult(null)
    setPhase('idle')
  }

  return {
    server,
    form,
    phase,
    loadError,
    errorCode,
    testResult,
    confirmDelete,
    setConfirmDelete,
    apiKeyInput,
    setApiKeyInput,
    showKey,
    setShowKey,
    locked,
    envKeyManaged,
    errors,
    hasErrors,
    dirty,
    busy,
    update,
    handleSave,
    handleTest,
    handleDeleteKey,
    handleReset,
  }
}
