import { describe, it, expect, beforeEach } from 'vitest'
import { screen } from '@testing-library/react'
import { AppShell } from './AppShell'
import { renderWithProviders } from '@/test/render'
import { useUIStore } from '@/stores/uiStore'

describe('AppShell 统一单行顶栏外壳', () => {
  beforeEach(() => {
    useUIStore.setState({ theme: 'light' })
  })

  it('首页 (/) 渲染单行 SiteNav 与完整页脚', () => {
    const { container } = renderWithProviders(
      <AppShell>
        <div>Home Content</div>
      </AppShell>,
      { initialEntries: ['/'] },
    )
    expect(screen.getByRole('navigation', { name: '主要' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: '工作区' })).toBeNull()
    expect(container.querySelector('.site-footer .footer-grid')).toBeInTheDocument()
    expect(container.querySelector('.site-footer-compact')).toBeNull()
  })

  it('工作区页面 (/tasks) 保持同一单行 SiteNav，页脚压缩为单行声明', () => {
    const { container } = renderWithProviders(<div />, {
      initialEntries: ['/tasks'],
      extraRoutes: [
        {
          path: '/tasks',
          element: (
            <AppShell>
              <div>Tasks Content</div>
            </AppShell>
          ),
        },
      ],
    })

    expect(screen.getByRole('navigation', { name: '主要' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: '工作区' })).toBeNull()
    expect(container.querySelector('.site-footer .footer-grid')).toBeNull()
    expect(container.querySelector('.site-footer-compact')).toBeInTheDocument()
    expect(
      screen.getByText(/AdSDK Agent · 仅用于已获得授权的 APK 测试、隐私审计与合规分析。/),
    ).toBeInTheDocument()
  })
})
