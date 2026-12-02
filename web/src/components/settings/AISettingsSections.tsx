import { Bot, Eye, EyeOff, Lock } from 'lucide-react'
import { StatusBadge } from '@/components/common/StatusBadge'
import type { AISettingsResponse, AISettingsTestResponse } from '@/types/aiSettings'
import { cn } from '@/utils'
import {
  RANGES,
  TEST_MESSAGES,
  TEST_TONES,
  type FormState,
  type Phase,
} from './aiSettingsForm'
import {
  CheckboxField,
  GroupTitle,
  NumberField,
  SelectField,
  TextField,
} from './AISettingsFields'

export function AISettingsStatusHeader({ server }: { server: AISettingsResponse }) {
  const keySourceLabel =
    server.api_key_source === 'environment'
      ? '环境变量'
      : server.api_key_source === 'local_store'
        ? '本机加密存储'
        : '未配置'

  return (
    <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[var(--hairline)]">
      <div className="min-w-0">
        <h3 className="text-sm font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
          <Bot size={15} /> AI 编排
        </h3>
        <div
          className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-[var(--text-tertiary)]"
          data-testid="ai-settings-summary"
        >
          <StatusBadge
            tone={server.enabled ? 'success' : 'neutral'}
            label={server.enabled ? 'AI 已启用' : 'AI 未启用'}
          />
          <span
            className={cn(
              'font-medium',
              server.api_key_configured ? 'text-[var(--success)]' : 'text-[var(--warning)]',
            )}
          >
            {server.api_key_configured ? 'Key 已配置' : 'Key 未配置'}
          </span>
          <span aria-hidden>·</span>
          <span>Key 来源:{keySourceLabel}</span>
          {server.locked_fields.length > 0 && (
            <>
              <span aria-hidden>·</span>
              <span className="inline-flex items-center gap-1 rounded-md border border-[var(--hairline)] bg-[var(--bg-soft)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
                <Lock size={10} /> 环境变量锁定 {server.locked_fields.length} 项
              </span>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

export function AISettingsFeedbackBanners({
  testResult,
  phase,
  loadError,
  errorCode,
}: {
  testResult: AISettingsTestResponse | null
  phase: Phase
  loadError: string | null
  errorCode: string | null
}) {
  return (
    <>
      {testResult && (
        <div
          className="rounded-[10px] border border-[var(--hairline)] bg-[var(--bg-soft)] px-3.5 py-2.5"
          data-testid="ai-settings-test-result"
        >
          <StatusBadge
            tone={TEST_TONES[testResult.status]}
            label={`${TEST_MESSAGES[testResult.status]}(${testResult.latency_ms} ms)`}
          />
          <details className="mt-1.5">
            <summary className="text-xs text-[var(--text-tertiary)] cursor-pointer hover:text-[var(--text-primary)]">
              技术详情
            </summary>
            <p className="text-xs font-mono text-[var(--text-tertiary)] mt-1 break-all">
              status={testResult.status} · provider={testResult.provider} · model=
              {testResult.model || '—'} · models_endpoint_supported=
              {String(testResult.models_endpoint_supported)}
              {testResult.safe_message ? ` · ${testResult.safe_message}` : ''}
            </p>
          </details>
        </div>
      )}

      {phase === 'error' && loadError && (
        <div
          className="rounded-[10px] border border-[var(--danger-line)] bg-[var(--danger-soft)] px-3.5 py-2.5"
          data-testid="ai-settings-error"
        >
          <p className="text-xs font-medium text-[var(--danger)]">{loadError}</p>
          {errorCode && (
            <details className="mt-1">
              <summary className="text-xs text-[var(--text-tertiary)] cursor-pointer">
                技术错误码
              </summary>
              <p className="text-xs font-mono text-[var(--text-tertiary)] mt-1 break-all">
                {errorCode}
              </p>
            </details>
          )}
        </div>
      )}
    </>
  )
}

export function AISettingsConnectionSection({
  form,
  server,
  locked,
  errors,
  envKeyManaged,
  apiKeyInput,
  showKey,
  onChangeApiKey,
  onToggleShowKey,
  onUpdate,
}: {
  form: FormState
  server: AISettingsResponse
  locked: Set<string>
  errors: Record<string, string>
  envKeyManaged: boolean
  apiKeyInput: string
  showKey: boolean
  onChangeApiKey: (value: string) => void
  onToggleShowKey: () => void
  onUpdate: <K extends keyof FormState>(key: K, value: FormState[K]) => void
}) {
  return (
    <section className="flex flex-col gap-3.5 min-w-0">
      <GroupTitle title="连接与凭据" />

      <CheckboxField
        id="ai-enabled"
        label="启用 AI 编排"
        checked={form.enabled}
        locked={locked.has('enabled')}
        onChange={(v) => onUpdate('enabled', v)}
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 min-w-0">
        <TextField
          id="ai-provider"
          label="Provider"
          value={form.provider}
          locked={locked.has('provider')}
          onChange={(v) => onUpdate('provider', v)}
          hint="支持 openai_compatible 或 deepseek（默认使用 DeepSeek）"
        />
        <TextField
          id="ai-model"
          label="Model"
          value={form.model}
          locked={locked.has('model')}
          error={errors.model}
          placeholder="deepseek-chat"
          onChange={(v) => onUpdate('model', v)}
        />
      </div>

      <TextField
        id="ai-base-url"
        label="Base URL"
        value={form.base_url}
        locked={locked.has('base_url')}
        error={errors.base_url}
        placeholder="https://api.deepseek.com"
        onChange={(v) => onUpdate('base_url', v)}
      />

      {/* ---- API Key(只提交,不回读) ---- */}
      <div className="flex flex-col gap-1.5 min-w-0">
        <label htmlFor="ai-api-key" className="text-xs font-medium text-[var(--text-secondary)]">
          API Key
          {envKeyManaged && (
            <span className="ml-1.5 inline-flex items-center gap-0.5 text-[var(--text-tertiary)] font-normal">
              <Lock size={11} /> 由环境变量管理
            </span>
          )}
        </label>
        <div className="flex items-center gap-2 min-w-0">
          <input
            id="ai-api-key"
            type={showKey ? 'text' : 'password'}
            value={apiKeyInput}
            disabled={envKeyManaged}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => onChangeApiKey(e.target.value)}
            placeholder={
              envKeyManaged
                ? '由环境变量 AI_API_KEY 管理'
                : server.api_key_configured
                  ? '已配置,留空表示保持不变'
                  : '请输入 API Key'
            }
            className={cn(
              'control-input flex-1 min-w-0 font-mono',
              envKeyManaged && 'opacity-50 cursor-not-allowed',
            )}
          />
          <button
            type="button"
            aria-label={showKey ? '隐藏输入' : '显示输入'}
            disabled={envKeyManaged}
            onClick={onToggleShowKey}
            className="control-icon shrink-0"
          >
            {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
          </button>
        </div>
        <p className="text-xs text-[var(--text-tertiary)]">
          API Key 仅提交到本机后端,并使用 Windows 用户级加密保存。页面不会读取或显示已保存的完整密钥。
        </p>
      </div>
    </section>
  )
}

export function AISettingsBudgetSection({
  form,
  locked,
  errors,
  onUpdate,
}: {
  form: FormState
  locked: Set<string>
  errors: Record<string, string>
  onUpdate: <K extends keyof FormState>(key: K, value: FormState[K]) => void
}) {
  return (
    <section className="flex flex-col gap-3.5 pt-4 border-t border-[var(--hairline)] min-w-0">
      <GroupTitle title="配额与超时" />
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 min-w-0">
        <NumberField
          id="ai-token-budget"
          label="默认 Token 预算"
          value={form.default_token_budget}
          range={RANGES.default_token_budget}
          locked={locked.has('default_token_budget')}
          error={errors.default_token_budget}
          onChange={(v) => onUpdate('default_token_budget', v)}
        />
        <NumberField
          id="ai-max-rounds"
          label="最大模型轮数"
          value={form.max_rounds}
          range={RANGES.max_rounds}
          locked={locked.has('max_rounds')}
          error={errors.max_rounds}
          onChange={(v) => onUpdate('max_rounds', v)}
        />
        <NumberField
          id="ai-max-tool-calls"
          label="最大工具调用数"
          value={form.max_tool_calls}
          range={RANGES.max_tool_calls}
          locked={locked.has('max_tool_calls')}
          error={errors.max_tool_calls}
          onChange={(v) => onUpdate('max_tool_calls', v)}
        />
        <NumberField
          id="ai-timeout"
          label="请求超时(秒)"
          value={form.timeout_seconds}
          range={RANGES.timeout_seconds}
          locked={locked.has('timeout_seconds')}
          error={errors.timeout_seconds}
          onChange={(v) => onUpdate('timeout_seconds', v)}
        />
        <NumberField
          id="ai-max-input"
          label="最大输入 Token"
          value={form.max_input_tokens}
          range={RANGES.max_input_tokens}
          locked={locked.has('max_input_tokens')}
          error={errors.max_input_tokens}
          onChange={(v) => onUpdate('max_input_tokens', v)}
        />
        <NumberField
          id="ai-max-output"
          label="最大输出 Token"
          value={form.max_output_tokens}
          range={RANGES.max_output_tokens}
          locked={locked.has('max_output_tokens')}
          error={errors.max_output_tokens}
          onChange={(v) => onUpdate('max_output_tokens', v)}
        />
      </div>
    </section>
  )
}

export function AISettingsPolicySection({
  form,
  locked,
  errors,
  onUpdate,
}: {
  form: FormState
  locked: Set<string>
  errors: Record<string, string>
  onUpdate: <K extends keyof FormState>(key: K, value: FormState[K]) => void
}) {
  return (
    <section className="flex flex-col gap-3.5 pt-4 border-t border-[var(--hairline)] min-w-0">
      <GroupTitle title="策略与缓存" />
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 min-w-0">
        <NumberField
          id="ai-cache-ttl"
          label="缓存 TTL(秒)"
          value={form.cache_ttl_seconds}
          range={RANGES.cache_ttl_seconds}
          locked={locked.has('cache_ttl_seconds')}
          error={errors.cache_ttl_seconds}
          onChange={(v) => onUpdate('cache_ttl_seconds', v)}
        />
        <SelectField
          id="ai-report-language"
          label="报告语言"
          value={form.report_language}
          locked={locked.has('report_language')}
          options={[
            { value: 'zh-CN', label: '简体中文 (zh-CN)' },
            { value: 'en-US', label: 'English (en-US)' },
          ]}
          onChange={(v) => onUpdate('report_language', v as 'zh-CN' | 'en-US')}
        />
      </div>

      <div className="flex flex-col gap-2.5 pt-1">
        <CheckboxField
          id="ai-cache-enabled"
          label="启用结果缓存"
          checked={form.cache_enabled}
          locked={locked.has('cache_enabled')}
          onChange={(v) => onUpdate('cache_enabled', v)}
        />
        <CheckboxField
          id="ai-allow-dynamic"
          label="允许动态工具(设备状态变更类)"
          checked={form.allow_dynamic_tools}
          locked={locked.has('allow_dynamic_tools')}
          onChange={(v) => onUpdate('allow_dynamic_tools', v)}
        />
      </div>
    </section>
  )
}
