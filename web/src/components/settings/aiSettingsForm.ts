import type { AISettingsResponse, AISettingsTestResponse } from '@/types/aiSettings'

/** 表单本地可编辑态(不含 API Key —— Key 单独管理,绝不与配置同存)。 */
export interface FormState {
  enabled: boolean
  provider: string
  base_url: string
  model: string
  default_token_budget: number
  max_rounds: number
  max_tool_calls: number
  timeout_seconds: number
  max_input_tokens: number
  max_output_tokens: number
  cache_enabled: boolean
  cache_ttl_seconds: number
  allow_dynamic_tools: boolean
  report_language: 'zh-CN' | 'en-US'
}

export type Phase =
  | 'loading'
  | 'idle'
  | 'saving'
  | 'saved'
  | 'testing'
  | 'deleting_key'
  | 'error'

export function toFormState(s: AISettingsResponse): FormState {
  return {
    enabled: s.enabled,
    provider: s.provider,
    base_url: s.base_url,
    model: s.model,
    default_token_budget: s.default_token_budget,
    max_rounds: s.max_rounds,
    max_tool_calls: s.max_tool_calls,
    timeout_seconds: s.timeout_seconds,
    max_input_tokens: s.max_input_tokens,
    max_output_tokens: s.max_output_tokens,
    cache_enabled: s.cache_enabled,
    cache_ttl_seconds: s.cache_ttl_seconds,
    allow_dynamic_tools: s.allow_dynamic_tools,
    report_language: s.report_language,
  }
}

/** 数值字段的合法区间,与后端 `_RANGES` 完全一致(前端先行校验,后端仍是权威)。 */
export const RANGES: Record<string, [number, number]> = {
  default_token_budget: [100, 100000],
  max_rounds: [1, 3],
  max_tool_calls: [1, 10],
  timeout_seconds: [5, 300],
  max_input_tokens: [500, 100000],
  max_output_tokens: [100, 10000],
  cache_ttl_seconds: [60, 604800],
}

export function validateAISettingsForm(form: FormState): Record<string, string> {
  const errors: Record<string, string> = {}
  for (const [key, [low, high]] of Object.entries(RANGES)) {
    const value = form[key as keyof FormState] as number
    if (!Number.isFinite(value) || value < low || value > high) {
      errors[key] = `应在 ${low}–${high} 之间`
    }
  }
  if (form.base_url) {
    const lowered = form.base_url.toLowerCase()
    if (!lowered.startsWith('http://') && !lowered.startsWith('https://')) {
      errors.base_url = '必须为 http 或 https'
    }
  }
  if (form.model && (form.model.length > 200 || /[\n\r]/.test(form.model))) {
    errors.model = '长度 1–200 且不得换行'
  }
  return errors
}

/** 测试结果的中文友好文案(技术错误码单独折叠展示)。 */
export const TEST_MESSAGES: Record<AISettingsTestResponse['status'], string> = {
  reachable: '连接正常',
  unreachable: '无法连接到该服务地址',
  invalid_configuration: '配置不完整或被网关拒绝',
  authentication_failed: 'API Key 鉴权失败',
  timeout: '连接超时',
}

export const TEST_TONES: Record<AISettingsTestResponse['status'], 'success' | 'danger' | 'warning'> = {
  reachable: 'success',
  unreachable: 'danger',
  invalid_configuration: 'warning',
  authentication_failed: 'danger',
  timeout: 'warning',
}
