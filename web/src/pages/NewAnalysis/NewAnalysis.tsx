import { AnimatePresence, motion } from 'framer-motion'
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  FileSearch,
  Loader2,
  Network,
  Play,
} from 'lucide-react'
import { GlassCard } from '@/components/common/GlassCard'
import { PageHeader } from '@/components/common/PageHeader'
import { ApkPathInput } from '@/components/analysis/ApkPathInput'
import { AnalysisModeSelector } from '@/components/analysis/AnalysisModeSelector'
import { AIOptionsSection } from './AIOptionsSection'
import { DynamicOptionsSection } from './DynamicOptionsSection'
import { Stepper } from './NewAnalysisFields'
import { SubmitSummaryStep } from './SubmitSummaryStep'
import { STEPS, useNewAnalysisWizard } from './useNewAnalysisWizard'

export default function NewAnalysis() {
  const wizard = useNewAnalysisWizard()
  const {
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
  } = wizard

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="新建分析"
        description="四步引导式提交：选择模式 → 填写 APK 路径 → 配置参数 → 确认提交。"
        eyebrow="分析 · 向导"
      />

      <Stepper current={stepIndex} />

      <AnimatePresence mode="wait">
        <motion.div
          key={step}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -6 }}
          transition={{ duration: 0.18 }}
        >
          {step === 'mode' && (
            <GlassCard padding="lg" highlight>
              <div className="flex items-center gap-2 mb-1 text-[var(--text-primary)]">
                <FileSearch size={17} />
                <h2 className="text-base font-semibold">选择分析模式</h2>
              </div>
              <p className="text-xs text-[var(--text-tertiary)] mb-4">
                静态分析仅解包识别；动态分析会在同意前后采集行为并可选记录流量。
              </p>
              <AnalysisModeSelector value={mode} onChange={setMode} disabled={submitting} />
            </GlassCard>
          )}

          {step === 'input' && (
            <GlassCard padding="lg" highlight className="flex flex-col gap-4">
              <div className="flex items-center gap-2 text-[var(--text-primary)]">
                <FileSearch size={17} />
                <h2 className="text-base font-semibold">提交输入</h2>
              </div>
              <ApkPathInput value={apkPath} onChange={setApkPath} disabled={submitting} required />
              {isDynamic && (
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="pkg"
                    className="text-sm font-medium text-[var(--text-secondary)]"
                  >
                    包名{' '}
                    <span className="text-[var(--text-tertiary)] font-normal">
                      (可选 · 用于精确定位)
                    </span>
                  </label>
                  <input
                    id="pkg"
                    value={packageName}
                    onChange={(e) => setPackageName(e.target.value)}
                    disabled={submitting}
                    placeholder="com.example.app"
                    spellCheck={false}
                    className="control-input font-mono"
                  />
                </div>
              )}
              {!canFromInput && apkPath.length > 0 && (
                <p className="text-xs text-[var(--warning)]">APK 路径应以 .apk 结尾。</p>
              )}
            </GlassCard>
          )}

          {step === 'options' && (
            <GlassCard padding="lg" highlight className="flex flex-col gap-5">
              <div className="flex items-center gap-2 text-[var(--text-primary)]">
                {isDynamic ? <Activity size={17} /> : <Network size={17} />}
                <h2 className="text-base font-semibold">配置参数</h2>
              </div>

              {!isDynamic && !isAI ? (
                <p className="text-sm text-[var(--text-tertiary)]">静态分析无需额外参数。</p>
              ) : isAI ? (
                <AIOptionsSection
                  aiAvailable={aiAvailable}
                  aiEnabledFlag={aiStatus.data?.enabled}
                  defaultTokenBudget={aiStatus.data?.default_token_budget}
                  objective={objective}
                  onChangeObjective={setObjective}
                  analysisScope={analysisScope}
                  onChangeAnalysisScope={setAnalysisScope}
                  allowDynamic={allowDynamic}
                  onChangeAllowDynamic={setAllowDynamic}
                  allowNetwork={allowNetwork}
                  onChangeAllowNetwork={setAllowNetwork}
                  deviceId={deviceId}
                  onChangeDeviceId={setDeviceId}
                  effectiveTokenBudget={effectiveTokenBudget}
                  onChangeTokenBudget={setTokenBudget}
                  submitting={submitting}
                />
              ) : (
                <DynamicOptionsSection
                  deviceId={deviceId}
                  onChangeDeviceId={setDeviceId}
                  packageName={packageName}
                  dynamicPolicy={dynamicPolicy}
                  onChangeDynamicPolicy={setDynamicPolicy}
                  diagnosticsData={diagnostics.data}
                  diagnosticsPending={diagnostics.isPending}
                  onRunDiagnostics={(params) => diagnostics.mutate(params)}
                  consentAfter={consentAfter}
                  onChangeConsentAfter={setConsentAfter}
                  timeoutSec={timeoutSec}
                  onChangeTimeoutSec={setTimeoutSec}
                  preSeconds={preSeconds}
                  onChangePreSeconds={setPreSeconds}
                  postSeconds={postSeconds}
                  onChangePostSeconds={setPostSeconds}
                  enableTraffic={enableTraffic}
                  onChangeEnableTraffic={setEnableTraffic}
                  enableUiStim={enableUiStim}
                  onChangeEnableUiStim={setEnableUiStim}
                  submitting={submitting}
                />
              )}
            </GlassCard>
          )}

          {step === 'submit' && (
            <SubmitSummaryStep
              mode={mode}
              apkPath={apkPath}
              isAI={isAI}
              isDynamic={isDynamic}
              objective={objective}
              analysisScope={analysisScope}
              allowDynamic={allowDynamic}
              allowNetwork={allowNetwork}
              effectiveTokenBudget={effectiveTokenBudget}
              aiAvailable={aiAvailable}
              deviceId={deviceId}
              packageName={packageName}
              dynamicPolicy={dynamicPolicy}
              consentAfter={consentAfter}
              preSeconds={preSeconds}
              postSeconds={postSeconds}
              enableTraffic={enableTraffic}
              enableUiStim={enableUiStim}
              timeoutSec={timeoutSec}
            />
          )}
        </motion.div>
      </AnimatePresence>

      {/* 吸顶底部操作条 */}
      <div className="sticky bottom-4 z-20 flex items-center justify-between gap-3 rounded-[var(--radius-glass)] border border-[var(--hairline)] bg-[var(--bg-panel)]/95 backdrop-blur-md px-4 py-3 shadow-sm">
        <button
          type="button"
          onClick={goPrev}
          disabled={stepIndex === 0 || submitting}
          className="control-button"
        >
          <ArrowLeft size={15} /> 上一步
        </button>

        <span className="hidden sm:inline text-xs text-[var(--text-tertiary)] tabular-nums">
          第 {stepIndex + 1} / {STEPS.length} 步 · {STEPS[stepIndex].title}
        </span>

        {stepIndex < STEPS.length - 1 ? (
          <button
            type="button"
            onClick={goNext}
            disabled={(step === 'input' && !canFromInput) || submitting}
            className="control-primary"
          >
            下一步 <ArrowRight size={15} />
          </button>
        ) : (
          <button
            type="button"
            onClick={handleSubmit}
            disabled={!canFromInput || submitting}
            className="control-primary"
          >
            {submitting ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
            {submitting ? '正在创建任务…' : '提交后台任务'}
          </button>
        )}
      </div>
    </div>
  )
}
