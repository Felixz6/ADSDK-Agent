import { useNavigate } from 'react-router-dom'
import { PlusCircle, FileSearch, ArrowRight } from 'lucide-react'
import { useAnalysisStore } from '@/stores/analysisStore'
import { EmptyState } from '@/components/common/States'
import { GlassCard } from '@/components/common/GlassCard'
import { RiskBadge } from '@/components/common/RiskBadge'
import { StatusBadge } from '@/components/common/StatusBadge'
import { useTasks } from '@/hooks/useTasks'
import { formatDateTime } from '@/utils'
import {
  riskBadgeLevel,
  riskLevelLabel,
  safeApplicationName,
  taskTypeLabel,
} from '@/utils/taskPresentation'

export type ExpectedResultKind = 'static' | 'dynamic' | 'report'

const COPY: Record<ExpectedResultKind, { title: string; desc: string; targetPath: string }> = {
  static: {
    title: '尚未进行静态分析',
    desc: '请先在「新建分析」中提交一个 APK 进行静态分析，或从下方选择最近已完成的任务查看。',
    targetPath: '/static',
  },
  dynamic: {
    title: '尚未进行动态分析',
    desc: '请先在「新建分析」中选择动态分析并提交，或从下方选择最近已完成的任务查看。',
    targetPath: '/dynamic',
  },
  report: {
    title: '暂无可查看的分析报告',
    desc: '请先在「新建分析」中提交静态或动态分析，或从下方选择最近已完成的任务查看报告。',
    targetPath: '/reports',
  },
}

/**
 * 结果页「尚无活跃结果」的统一空态。
 * 引导用户去「新建分析」/「查看历史」，并列出最近已完成的对应任务供一键进入。
 */
export function NoActiveResult({ expected }: { expected: ExpectedResultKind }) {
  const navigate = useNavigate()
  const { title, desc, targetPath } = COPY[expected]
  const recentQuery = useTasks({
    status: 'completed',
    task_type: expected === 'report' ? undefined : expected,
    page: 1,
    page_size: 5,
  })
  const recentTasks = (recentQuery.data?.items ?? []).filter((task) =>
    expected === 'report' ? Boolean(task.report_json_path) : true,
  )

  return (
    <div className="flex flex-col gap-5">
      <EmptyState
        icon={<FileSearch size={28} />}
        title={title}
        description={desc}
        action={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => navigate('/analysis/new')}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-[10px] text-sm font-medium bg-[var(--accent-blue)] text-[var(--text-on-accent)] hover:brightness-110 transition"
            >
              <PlusCircle size={15} /> 新建分析
            </button>
            <button
              type="button"
              onClick={() => navigate('/tasks')}
              className="px-3.5 py-1.5 rounded-[10px] text-sm border border-[var(--border-soft)] text-[var(--text-secondary)] hover:bg-[var(--fill-hover)]"
            >
              查看历史
            </button>
          </div>
        }
      />

      {recentTasks.length > 0 && (
        <GlassCard padding="none">
          <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--hairline)]">
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">最近完成的分析</h3>
            <button
              type="button"
              onClick={() => navigate('/tasks')}
              className="text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] inline-flex items-center gap-1 transition-colors"
            >
              全部任务 <ArrowRight size={13} />
            </button>
          </div>
          <ul className="divide-y divide-[var(--hairline)]">
            {recentTasks.map((task) => {
              const displayName = safeApplicationName({
                appName: task.app_name,
                apkPath: task.apk_path,
                packageName: task.package_name,
              })
              return (
                <li key={task.id}>
                  <button
                    type="button"
                    onClick={() => navigate(`${targetPath}?task_id=${encodeURIComponent(task.id)}`)}
                    className="w-full text-left px-5 py-3 hover:bg-[var(--fill-hover)] transition-colors flex items-center gap-3"
                  >
                    <span className="shrink-0">
                      <StatusBadge tone="success" label={taskTypeLabel(task.task_type)} size="sm" />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium text-[var(--text-primary)] truncate">
                        {displayName}
                      </span>
                      {task.package_name && task.package_name !== displayName && (
                        <span className="block text-xs text-[var(--text-tertiary)] font-mono truncate">
                          {task.package_name}
                        </span>
                      )}
                    </span>
                    {task.risk_level && (
                      <RiskBadge
                        level={riskBadgeLevel(task.risk_level)}
                        label={riskLevelLabel(task.risk_level)}
                      />
                    )}
                    <span className="text-xs text-[var(--text-tertiary)] tabular-nums shrink-0 hidden sm:inline">
                      {formatDateTime(task.completed_at ?? task.created_at)}
                    </span>
                    <ArrowRight size={14} className="text-[var(--text-tertiary)] shrink-0" />
                  </button>
                </li>
              )
            })}
          </ul>
        </GlassCard>
      )}
    </div>
  )
}

/** 取活跃结果;若与期望模式不符,展示空态 */
export function useActiveResult(expected: 'static' | 'dynamic') {
  const store = useAnalysisStore()
  const matched = store.active && store.kind === expected ? store.active : null
  return matched
}
