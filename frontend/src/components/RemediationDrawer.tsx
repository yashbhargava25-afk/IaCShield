import React, { useState } from "react";
import {
  Check,
  CheckCircle,
  Copy,
  EyeOff,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-react";
import type { FindingStatus, ScanOut } from "../types/cspm";
import {
  BlastRadiusBadge,
  CisStatusBadge,
  FindingStatusBadge,
  SeverityBadge,
} from "./StatusBadges";

interface RemediationDrawerProps {
  scan: ScanOut | null;
  updatingFindingId: string | null;
  onClose: () => void;
  onUpdateFindingStatus: (
    findingId: string,
    status: FindingStatus
  ) => Promise<void>;
}

export const RemediationDrawer: React.FC<RemediationDrawerProps> = ({
  scan,
  updatingFindingId,
  onClose,
  onUpdateFindingStatus,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (!scan) return null;

  const handleCopy = async (id: string, patchText: string) => {
    try {
      await navigator.clipboard.writeText(patchText);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // clipboard fallback ignored
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="w-full max-w-4xl bg-[#090D16] border-l border-slate-800 h-full flex flex-col shadow-2xl">
        {/* Drawer Header */}
        <div className="px-6 py-4 bg-[#111827] border-b border-slate-800 flex items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 flex-wrap">
              <span className="font-mono text-xs font-semibold text-sky-400">
                {scan.scan_code}
              </span>
              <CisStatusBadge status={scan.cis_status} />
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                Score: {scan.compliance_score.toFixed(1)}%
              </span>
            </div>
            <h2 className="text-lg font-bold text-white mt-1">
              {scan.environment_name} — Auto-Remediation Workbench
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Engine: {scan.artifact_type} · {scan.findings.length} finding(s) ·{" "}
              {scan.scan_duration_ms.toFixed(1)} ms
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {scan.alert_metadata && (
            <div className="rounded-xl bg-rose-950/30 border border-rose-500/40 p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-rose-300 mb-2">
                Extracted RFC-5322 Alert IOCs
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                {Object.entries(scan.alert_metadata).map(([k, v]) => (
                  <div key={k} className="text-slate-300 truncate">
                    <span className="text-slate-500">{k}: </span>
                    <span className="text-rose-200">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {scan.findings.length === 0 ? (
            <div className="rounded-xl bg-emerald-950/25 border border-emerald-500/40 p-8 text-center">
              <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto mb-2" />
              <h3 className="text-base font-semibold text-white">
                Zero Misconfigurations Detected
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                All evaluated CIS AWS / Kubernetes / IAM guardrails passed with 100.0% posture compliance.
              </p>
            </div>
          ) : (
            scan.findings.map((finding) => {
              const isBusy = updatingFindingId === finding.id;
              return (
                <article
                  key={finding.id}
                  className="rounded-xl bg-[#111827] border border-slate-800 p-5 space-y-4 shadow-md"
                >
                  <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-bold text-sky-300">
                          {finding.rule_id}
                        </span>
                        <SeverityBadge severity={finding.severity} />
                        <BlastRadiusBadge blastRadius={finding.blast_radius} />
                        <FindingStatusBadge status={finding.status} />
                        <span className="text-[11px] text-slate-400 font-mono">
                          {finding.framework}
                        </span>
                      </div>
                      <h4 className="text-sm font-semibold text-white">
                        {finding.title}
                      </h4>
                      <p className="text-xs font-mono text-slate-400">
                        Resource: {finding.resource_identifier}
                      </p>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {finding.status !== "REMEDIATED" && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            onUpdateFindingStatus(finding.id, "REMEDIATED")
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition disabled:opacity-50"
                        >
                          <CheckCircle className="w-3.5 h-3.5" />
                          Mark Remediated
                        </button>
                      )}
                      {finding.status !== "SUPPRESSED" && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            onUpdateFindingStatus(finding.id, "SUPPRESSED")
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition disabled:opacity-50"
                        >
                          <EyeOff className="w-3.5 h-3.5" />
                          Suppress
                        </button>
                      )}
                      {finding.status !== "OPEN" && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            onUpdateFindingStatus(finding.id, "OPEN")
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-amber-300 text-xs font-medium transition disabled:opacity-50"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          Reopen
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Side-by-Side Vulnerable vs Hardened Patch */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                    <div className="rounded-lg bg-[#090D16] border border-rose-500/30 overflow-hidden">
                      <div className="px-3 py-1.5 bg-rose-950/30 border-b border-rose-500/20 text-[11px] font-semibold uppercase tracking-wider text-rose-300">
                        Vulnerable Config Snippet
                      </div>
                      <pre className="p-3 text-xs font-mono text-rose-200 whitespace-pre-wrap break-words overflow-x-auto">
                        {finding.evidence_snippet}
                      </pre>
                    </div>

                    <div className="rounded-lg bg-[#090D16] border border-emerald-500/30 overflow-hidden">
                      <div className="px-3 py-1.5 bg-emerald-950/30 border-b border-emerald-500/20 flex items-center justify-between">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                          Hardened Remediation Patch
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopy(finding.id, finding.remediation_patch)
                          }
                          className="inline-flex items-center gap-1 text-[11px] text-emerald-300 hover:text-emerald-200 font-medium"
                        >
                          {copiedId === finding.id ? (
                            <>
                              <Check className="w-3 h-3" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3" />
                              Copy Patch
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="p-3 text-xs font-mono text-emerald-200 whitespace-pre-wrap break-words overflow-x-auto">
                        {finding.remediation_patch}
                      </pre>
                    </div>
                  </div>
                </article>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
