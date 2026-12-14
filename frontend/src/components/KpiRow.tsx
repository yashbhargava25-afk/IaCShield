import React from "react";
import { Activity, AlertTriangle, CheckCircle2, Gauge } from "lucide-react";
import type { ScanOut } from "../types/cspm";

interface KpiRowProps {
  scans: ScanOut[];
}

export const KpiRow: React.FC<KpiRowProps> = ({ scans }) => {
  const totalScans = scans.length;
  const avgScore =
    totalScans > 0
      ? scans.reduce((acc, s) => acc + s.compliance_score, 0) / totalScans
      : 100;

  const openCritical = scans.reduce((acc, s) => acc + s.critical_count, 0);
  const openHigh = scans.reduce((acc, s) => acc + s.high_count, 0);
  const openCritHigh = openCritical + openHigh;

  const meanLatency =
    totalScans > 0
      ? scans.reduce((acc, s) => acc + s.scan_duration_ms, 0) / totalScans
      : 0;

  const compliantCount = scans.filter((s) => s.cis_status === "COMPLIANT").length;

  return (
    <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <div className="bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Environments Audited
          </span>
          <Activity className="w-4 h-4 text-sky-400" />
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold text-white">{totalScans}</span>
          <span className="text-xs text-emerald-400 font-medium">
            {compliantCount} compliant
          </span>
        </div>
        <p className="mt-1 text-xs text-slate-500">
          Terraform, Kubernetes, IAM & GuardDuty .eml
        </p>
      </div>

      <div className="bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Avg CIS Compliance Score
          </span>
          <CheckCircle2
            className={`w-4 h-4 ${
              avgScore >= 80
                ? "text-emerald-400"
                : avgScore >= 55
                ? "text-amber-400"
                : "text-rose-400"
            }`}
          />
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold text-white">
            {avgScore.toFixed(1)}%
          </span>
          <span className="text-xs text-slate-400">threshold 80.0%</span>
        </div>
        <div className="mt-2 h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-500 ${
              avgScore >= 80
                ? "bg-emerald-500"
                : avgScore >= 55
                ? "bg-amber-500"
                : "bg-rose-500"
            }`}
            style={{ width: `${Math.min(100, Math.max(0, avgScore))}%` }}
          />
        </div>
      </div>

      <div className="bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Open Critical / High Drifts
          </span>
          <AlertTriangle
            className={`w-4 h-4 ${
              openCritHigh > 0 ? "text-rose-400" : "text-emerald-400"
            }`}
          />
        </div>
        <div className="mt-3 flex items-baseline gap-3">
          <span className="text-3xl font-bold text-white">{openCritHigh}</span>
          <span className="text-xs text-rose-300 font-mono">
            {openCritical} CRIT · {openHigh} HIGH
          </span>
        </div>
        <p className="mt-1 text-xs text-slate-500">
          Recalculated live upon patch remediation
        </p>
      </div>

      <div className="bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Mean Policy Eval Time
          </span>
          <Gauge className="w-4 h-4 text-emerald-400" />
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold text-white">
            {meanLatency.toFixed(1)}
          </span>
          <span className="text-sm text-slate-400 font-mono">ms</span>
        </div>
        <p className="mt-1 text-xs text-slate-500">
          Deterministic AST/YAML & RFC-5322 parser
        </p>
      </div>
    </section>
  );
};
