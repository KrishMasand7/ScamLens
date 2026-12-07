import { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="relative flex min-h-screen bg-navy-950 text-slate-100">
      {/* Subtle SOC ambient grid + radial glow */}
      <div className="pointer-events-none fixed inset-0 soc-grid-bg opacity-80" />
      <div className="pointer-events-none fixed inset-0 bg-hero-radial" />

      <Sidebar isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />

      <div className="relative flex flex-1 flex-col min-w-0">
        <TopBar onOpenMenu={() => setSidebarOpen(true)} />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 animate-fade-in">
          <div className="mx-auto max-w-7xl">{<Outlet />}</div>
        </main>
      </div>
    </div>
  );
}
