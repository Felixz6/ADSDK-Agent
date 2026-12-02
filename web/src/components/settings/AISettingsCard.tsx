/**
 * M6B —— AI 配置表单(Settings 页面内的可编辑卡片)。
 *
 * 安全设计(与后端契约一致):
 * - API Key **只提交、不回读**。输入框初始为空,永不回填已保存的 Key;
 *   保存成功后立即清空本地输入态;组件卸载时也清空。
 * - Key 不写入 localStorage / sessionStorage / IndexedDB / URL / 全局 Store。
 *   它只存在于本组件 Hook 的 `useState` 中,随组件生命周期结束而消失。
 * - 环境变量管理的字段由后端 `locked_fields` 标记,前端一律禁用并提示,
 *   不允许本地保存覆盖环境变量。
 * - 删除已保存 Key 是独立操作(带二次确认),普通保存的空 Key 不会误删。
 */
import { Bot, Loader2, Plug, RotateCcw, Save, Trash2 } from 'lucide-react'
import { GlassCard } from '@/components/common/GlassCard'
import { ConfirmDialog } from '@/components/common/ConfirmDialog'
import { useAISettingsForm } from './useAISettingsForm'
import {
  AISettingsBudgetSection,
  AISettingsConnectionSection,
  AISettingsFeedbackBanners,
  AISettingsPolicySection,
  AISettingsStatusHeader,
} from './AISettingsSections'

export function AISettingsCard() {
  const {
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
  } = useAISettingsForm()

  if (phase === 'loading' || !form || !server) {
    return (
      <GlassCard padding="md" highlight>
        <h3 className="text-sm font-semibold text-[var(--text-primary)] mb-3 flex items-center gap-1.5">
          <Bot size={15} /> AI 编排
        </h3>
        {phase === 'error' ? (
          <p className="text-xs text-[var(--danger)]" data-testid="ai-settings-load-error">
            {loadError ?? '读取 AI 配置失败。'}
          </p>
        ) : (
          <p className="text-xs text-[var(--text-tertiary)]" data-testid="ai-settings-loading">
            正在读取 AI 配置…
          </p>
        )}
      </GlassCard>
    )
  }

  return (
    <GlassCard padding="md" highlight className="flex flex-col gap-5">
      <AISettingsStatusHeader server={server} />

      <AISettingsFeedbackBanners
        testResult={testResult}
        phase={phase}
        loadError={loadError}
        errorCode={errorCode}
      />

      <AISettingsConnectionSection
        form={form}
        server={server}
        locked={locked}
        errors={errors}
        envKeyManaged={envKeyManaged}
        apiKeyInput={apiKeyInput}
        showKey={showKey}
        onChangeApiKey={setApiKeyInput}
        onToggleShowKey={() => setShowKey((v) => !v)}
        onUpdate={update}
      />

      <AISettingsBudgetSection form={form} locked={locked} errors={errors} onUpdate={update} />

      <AISettingsPolicySection form={form} locked={locked} errors={errors} onUpdate={update} />

      {/* ---- 操作按钮 ---- */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-[var(--hairline)]">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSave}
            disabled={busy || hasErrors || !dirty}
            data-testid="ai-settings-save"
            className="control-primary"
          >
            {phase === 'saving' ? (
              <Loader2 size={14} className="animate-spin" />
            ) : (
              <Save size={14} />
            )}
            保存配置
          </button>
          <button
            type="button"
            onClick={handleTest}
            disabled={busy}
            data-testid="ai-settings-test"
            className="control-button"
          >
            {phase === 'testing' ? (
              <Loader2 size={14} className="animate-spin" />
            ) : (
              <Plug size={14} />
            )}
            测试连接
          </button>
          <button
            type="button"
            onClick={handleReset}
            disabled={busy || !dirty}
            data-testid="ai-settings-reset"
            className="control-button"
          >
            <RotateCcw size={14} /> 重置未保存修改
          </button>
          {phase === 'saved' && (
            <span
              className="text-xs font-medium text-[var(--success)]"
              data-testid="ai-settings-saved"
            >
              已保存
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={() => setConfirmDelete(true)}
          disabled={busy || envKeyManaged || !server.api_key_configured}
          data-testid="ai-settings-delete-key"
          className="inline-flex items-center gap-1.5 min-h-[36px] px-3.5 rounded-full text-xs font-medium border border-[var(--danger-line)] text-[var(--danger)] hover:bg-[var(--danger-soft)] transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
        >
          {phase === 'deleting_key' ? (
            <Loader2 size={14} className="animate-spin" />
          ) : (
            <Trash2 size={14} />
          )}
          删除已保存 API Key
        </button>
      </div>

      <p className="text-xs text-[var(--text-tertiary)] leading-relaxed -mt-2">
        配置优先级:环境变量 &gt; 本机保存 &gt; 代码默认值。被环境变量管理的字段在此页面只读。
        AI 不可用时,确定性分析与报告仍照常生成。
      </p>

      <ConfirmDialog
        open={confirmDelete}
        title="删除已保存的 API Key?"
        description="此操作会删除本机加密保存的 API Key,无法恢复。环境变量配置的 Key 不受影响。"
        confirmLabel="删除"
        tone="danger"
        onConfirm={handleDeleteKey}
        onCancel={() => setConfirmDelete(false)}
      />
    </GlassCard>
  )
}
