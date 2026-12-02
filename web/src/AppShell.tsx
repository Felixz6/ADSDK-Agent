import { Suspense, type ReactNode, useEffect } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { SiteNav } from '@/components/layout/SiteNav'
import { SiteFooter } from '@/components/layout/SiteFooter'
import { LoadingState } from '@/components/common/States'
import { ToastViewport } from '@/components/common/Toast'
import { useUIStore, applyTheme } from '@/stores/uiStore'

export interface AppShellProps {
  children?: ReactNode
}

export function AppShell({ children }: AppShellProps) {
  const theme = useUIStore((s) => s.theme)
  const { pathname } = useLocation()
  const isHome = pathname === '/'

  useEffect(() => {
    applyTheme(theme)
  }, [theme])

  return (
    <div className="site">
      <a className="skip" href="#main">
        跳到主要内容
      </a>
      <SiteNav />
      <main id="main" tabIndex={-1} className={isHome ? 'site-home' : 'site-page'}>
        <Suspense fallback={<LoadingState title="正在加载页面…" />}>
          {children ?? <Outlet />}
        </Suspense>
      </main>
      <SiteFooter compact={!isHome} />
      <ToastViewport />
    </div>
  )
}

export default AppShell
