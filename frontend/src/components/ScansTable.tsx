import React, { useState } from "react";
import { ChevronRight, Filter, Layers } from "lucide-react";
import type { CisStatus, ScanOut } from "../types/cspm";
import { CisStatusBadge } from "./StatusBadges";

interface ScansTableProps {
  scans: ScanOut[];
  selectedScanId: string | null;
  onSelectScan: (scan: ScanOut) => void;
}

export const ScansTable: React.FC<ScansTableProps> = ({
  scans,
  selectedScanId,
  onSelectScan,
}) => {
  const [statusFilter, setStatusFilter] = useState<CisStatus | "ALL">("ALL");

  const filteredScans =
    statusFilter === "ALL"
      ? scans
      : scans.filter((s) => s.cis_status === statusFilter);

  return (
    <section className="bg-[#111827] border border-slate-800/90 rounded-xl shadow-lg overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="flex items-center gap-2">
          <Layers className="w-4 h-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">
            Cloud Posture Audits & Drift History
          </h2>
          <span className="text-xs text-slate-400">
            ({filteredScans.length} scans)
          </span>
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          <Filter className="w-3.5 h-3.5 text-slate-400 mr-1" />
          {(["ALL", "NON_COMPLIANT", "DRIFT_DETECTED", "COMPLIANT"] as const).map(
            (st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium transition ${
                  statusFilter === st
                    ? "bg-emerald-600 text-white"
                    : "bg-[#090D16] text-slate-400 hover:text-slate-200 border border-slate-800"
                }`}
              >
                {st.replace("_", " ")}
              </button>
            )
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800/80 bg-[#090D16]/60 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-3 px-4">Scan Code</th>
              <th className="py-3 px-4">Environment</th>
              <th className="py-3 px-4">Artifact Engine</th>
              <th className="py-3 px-4">Compliance Score</th>
              <th className="py-3 px-4">CIS Status</th>
              <th className="py-3 px-4">Open Severity</th>
              <th className="py-3 px-4">Duration</th>
              <th className="py-3 px-4 text-right">Inspect</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-sm">
            {filteredScans.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-slate-500 text-xs">
                  No posture scans match the selected filter.
                </td>
              </tr>
            ) : (
              filteredScans.map((scan) => {
                const isSelected = scan.id === selectedScanId;
                return (
                  <tr
                    key={scan.id}
                    onClick={() => onSelectScan(scan)}
                    className={`cursor-pointer transition ${
                      isSelected
                        ? "bg-emerald-950/25"
                        : "hover:bg-slate-800/40"
                    }`}
                  >
                    <td className="py-3 px-4 font-mono text-xs text-sky-300 font-semibold">
                      {scan.scan_code}
                    </td>
                    <td className="py-3 px-4 font-medium text-white">
                      {scan.environment_name}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300">
                        {scan.artifact_type}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2.5 min-w-[120px]">
                        <span className="font-mono text-xs font-bold text-white w-12">
                          {scan.compliance_score.toFixed(1)}%
                        </span>
                        <div className="flex-1 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              scan.compliance_score >= 80
                                ? "bg-emerald-500"
                                : scan.compliance_score >= 50
                                ? "bg-amber-500"
                                : "bg-rose-500"
                            }`}
                            style={{ width: `${scan.compliance_score}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <CisStatusBadge status={scan.cis_status} />
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5 font-mono text-[11px]">
                        <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300">
                          C:{scan.critical_count}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-300">
                          H:{scan.high_count}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">
                          M:{scan.medium_count}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-400">
                      {scan.scan_duration_ms.toFixed(1)} ms
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectScan(scan);
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                      >
                        Remediate
                        <ChevronRight className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
