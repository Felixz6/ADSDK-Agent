import { describe, it, expect } from 'vitest'
import { http, HttpResponse } from 'msw'
import { screen } from '@testing-library/react'
import Dashboard from './Dashboard'
import { renderWithProviders } from '@/test/render'
import { server } from '@/test/msw-server'

describe('Dashboard — 全量统计接入 /tasks/stats', () => {
  it('展示超过分页上限的真实任务总数、类型分布与最近风险', async () => {
    server.use(
      http.get('http://127.0.0.1:8000/tasks/stats', () =>
        HttpResponse.json({
          total: 142,
          by_status: { completed: 120, running: 2, queued: 1, failed: 19 },
          by_type: { static: 95, dynamic: 47 },
          by_risk_level: { low: 80, medium: 30, high: 8, critical: 2 },
          latest_risk_task: {
            id: 'risk-latest',
            task_type: 'dynamic',
            status: 'completed',
            apk_path: 'D:/authorized/latest.apk',
            apk_snapshot_path: null,
            apk_sha256: null,
            package_name: 'com.example.latest',
            app_name: '最新应用',
            version_name: '2.0',
            version_code: '2',
            device_id: null,
            enable_traffic: true,
            enable_ui_stimulation: false,
            progress_percent: 100,
            current_stage: 'completed',
            error_code: null,
            error_message: null,
            report_json_path: null,
            report_markdown_path: null,
            report_html_path: null,
            risk_score: 78,
            risk_level: 'high',
            request_payload: {},
            created_at: '2026-01-02T00:00:00Z',
            started_at: '2026-01-02T00:00:00Z',
            completed_at: '2026-01-02T00:02:00Z',
            updated_at: '2026-01-02T00:02:00Z',
            steps: [],
          },
        }),
      ),
    )

    renderWithProviders(<Dashboard />)
    expect(await screen.findByText('142')).toBeInTheDocument()
    expect(screen.getByText('95')).toBeInTheDocument()
    expect(screen.getByText('47')).toBeInTheDocument()
    expect(screen.getByText('78')).toBeInTheDocument()
    expect(screen.getByText('高风险任务：10')).toBeInTheDocument()
  })
})
