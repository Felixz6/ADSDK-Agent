import { lazy } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { AppShell } from '@/AppShell'

const HomePage = lazy(() => import('@/pages/Home/Home'))
const DashboardPage = lazy(() => import('@/pages/Dashboard/Dashboard'))
const NewAnalysisPage = lazy(() => import('@/pages/NewAnalysis/NewAnalysis'))
const TasksPage = lazy(() => import('@/pages/Tasks/Tasks'))
const TaskDetailPage = lazy(() => import('@/pages/TaskDetail/TaskDetail'))
const ComparisonPage = lazy(() => import('@/pages/Comparison/Comparison'))
const StaticAnalysisPage = lazy(() => import('@/pages/StaticAnalysis/StaticAnalysis'))
const DynamicAnalysisPage = lazy(() => import('@/pages/DynamicAnalysis/DynamicAnalysis'))
const TrafficPage = lazy(() => import('@/pages/Traffic/Traffic'))
const ReportsPage = lazy(() => import('@/pages/Reports/Reports'))
const EnvironmentPage = lazy(() => import('@/pages/Environment/Environment'))
const SettingsPage = lazy(() => import('@/pages/Settings/Settings'))

export function AppRouter() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route path="/" element={<HomePage />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/analysis/new" element={<NewAnalysisPage />} />
        <Route path="/tasks" element={<TasksPage />} />
        <Route path="/tasks/:id" element={<TaskDetailPage />} />
        <Route path="/comparisons" element={<ComparisonPage />} />
        <Route path="/static" element={<StaticAnalysisPage />} />
        <Route path="/dynamic" element={<DynamicAnalysisPage />} />
        <Route path="/traffic" element={<TrafficPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/environment" element={<EnvironmentPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default AppRouter
