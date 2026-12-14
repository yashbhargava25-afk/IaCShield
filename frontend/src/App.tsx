import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Shield } from "lucide-react";
import {
  fetchHealth,
  fetchScans,
  runAuditScan,
  updateFindingStatus,
  uploadEmlAlert,
} from "./api/client";
import { AnalyticsCharts } from "./components/AnalyticsCharts";
import { KpiRow } from "./components/KpiRow";
import { RemediationDrawer } from "./components/RemediationDrawer";
import { ScannerWorkbench } from "./components/ScannerWorkbench";
import { ScansTable } from "./components/ScansTable";
import type {
  ArtifactType,
  FindingStatus,
  HealthOut,
  PresetName,
  ScanOut,
} from "./types/cspm";

export const App: React.FC = () => {
  const [scans, setScans] = useState<ScanOut[]>([]);
  const [health, setHealth] = useState<HealthOut | null>(null);
  const [selectedScan, setSelectedScan] = useState<ScanOut | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [updatingFindingId, setUpdatingFindingId] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setErrorBanner(null);
    try {
      const [healthData, scansData] = await Promise.all([
        fetchHealth().catch(() => null),
        fetchScans(),
      ]);
      setHealth(healthData);
      setScans(scansData);
      setSelectedScan((prev) =>
        prev ? scansData.find((s) => s.id === prev.id) ?? prev : null
      );
    } catch (err) {
      setHealth(null);
      setErrorBanner(
        err instanceof Error
          ? `Control plane unreachable: ${err.message}`
          : "Control plane unreachable"
      );
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const handleRunAudit = async (payload: {
    environment_name?: string;
    artifact_type?: ArtifactType;
    content?: string;
    preset?: PresetName;
  }) => {
    setIsScanning(true);
    setErrorBanner(null);
    try {
      const created = await runAuditScan(payload);
      setScans((prev) => [created, ...prev]);
      setSelectedScan(created);
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? `Audit failed: ${err.message}` : "Audit failed"
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleUploadEml = async (file: File, environmentName: string) => {
    setIsScanning(true);
    setErrorBanner(null);
    try {
      const created = await uploadEmlAlert(file, environmentName);
      setScans((prev) => [created, ...prev]);
      setSelectedScan(created);
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? `.eml ingestion failed: ${err.message}`
          : ".eml ingestion failed"
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleUpdateFindingStatus = async (
    findingId: string,
    status: FindingStatus
  ) => {
    setUpdatingFindingId(findingId);
    setErrorBanner(null);
    try {
      const patched = await updateFindingStatus(findingId, status);
      const applyUpdate = (scan: ScanOut): ScanOut => {
        if (scan.id !== patched.scan_id) return scan;
        return {
          ...scan,
          compliance_score: patched.compliance_score,
          cis_status: patched.cis_status,
          critical_count: patched.critical_count,
          high_count: patched.high_count,
          medium_count: patched.medium_count,
          findings: scan.findings.map((f) =>
            f.id === patched.finding.id ? patched.finding : f
          ),
        };
      };

      setScans((prev) => prev.map(applyUpdate));
      setSelectedScan((prev) => (prev ? applyUpdate(prev) : null));
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? `Failed to update finding: ${err.message}`
          : "Failed to update finding"
      );
    } finally {
      setUpdatingFindingId(null);
    }
  };

  const isOnline =
    health !== null && health.database === "ok" && health.redis === "ok";
  const isApiReachable = health !== null;

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      {/* Top Header */}
      <header className="sticky top-0 z-30 bg-[#090D16]/90 backdrop-blur border-b border-slate-800/90">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center">
              <Shield className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-base sm:text-lg font-bold tracking-tight text-white">
                CloudGuard CSPM & IaC Drift Control Plane
              </h1>
              <p className="text-[11px] text-slate-400 hidden sm:block">
                Automated CIS AWS v3, Kubernetes v1.8 RBAC & GuardDuty Alert Posture Engine
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-semibold border ${
                isOnline
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                  : isApiReachable
                  ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
                  : "bg-rose-500/15 text-rose-300 border-rose-500/40"
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  isOnline
                    ? "bg-emerald-400 animate-pulse"
                    : isApiReachable
                    ? "bg-amber-400"
                    : "bg-rose-400"
                }`}
              />
              <span>{isApiReachable ? "ONLINE" : "OFFLINE"}</span>
              {health && (
                <span className="hidden md:inline text-[11px] font-mono opacity-80">
                  · PG:{health.database} · Redis:{health.redis}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={() => void loadDashboard()}
              className="p-2 rounded-lg bg-[#111827] hover:bg-slate-800 border border-slate-800 text-slate-300 transition"
              title="Refresh control plane"
            >
              <RefreshCw
                className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`}
              />
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
        {errorBanner && (
          <div className="rounded-xl bg-rose-950/40 border border-rose-500/40 px-4 py-3 text-xs text-rose-200 flex items-center justify-between">
            <span>{errorBanner}</span>
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              className="text-rose-300 hover:text-white font-semibold ml-4"
            >
              Dismiss
            </button>
          </div>
        )}

        <KpiRow scans={scans} />

        <ScannerWorkbench
          isScanning={isScanning}
          onRunAudit={handleRunAudit}
          onUploadEml={handleUploadEml}
        />

        <AnalyticsCharts scans={scans} />

        <ScansTable
          scans={scans}
          selectedScanId={selectedScan?.id ?? null}
          onSelectScan={setSelectedScan}
        />
      </main>

      <RemediationDrawer
        scan={selectedScan}
        updatingFindingId={updatingFindingId}
        onClose={() => setSelectedScan(null)}
        onUpdateFindingStatus={handleUpdateFindingStatus}
      />
    </div>
  );
};

export default App;
