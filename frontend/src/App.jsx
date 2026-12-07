import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ScanSearch, FolderSearch, Share2, FileText } from 'lucide-react';
import { AppLayout } from '@/components/layout/AppLayout';
import { DashboardPage } from '@/pages/DashboardPage';
import { ModulePlaceholderPage } from '@/pages/ModulePlaceholderPage';

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppLayout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route
            path="/analyze"
            element={
              <ModulePlaceholderPage
                title="Evidence Analyzer"
                description="Multi-modal suspicious URL, message, and screenshot threat inspection."
                icon={ScanSearch}
              />
            }
          />
          <Route
            path="/investigations"
            element={
              <ModulePlaceholderPage
                title="Investigations"
                description="Case history, triage queue, and saved threat assessments."
                icon={FolderSearch}
              />
            }
          />
          <Route
            path="/threat-graph"
            element={
              <ModulePlaceholderPage
                title="Threat Graph"
                description="Interactive React Flow entity relationship & IOC correlation canvas."
                icon={Share2}
              />
            }
          />
          <Route
            path="/reports"
            element={
              <ModulePlaceholderPage
                title="Intel Reports"
                description="Forensic investigation summaries and jsPDF report exports."
                icon={FileText}
              />
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
