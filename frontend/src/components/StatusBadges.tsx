import React from "react";
import type { CisStatus, FindingStatus } from "../types/cspm";

export const CisStatusBadge: React.FC<{ status: CisStatus }> = ({ status }) => {
  const styles: Record<CisStatus, string> = {
    COMPLIANT:
      "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40",
    DRIFT_DETECTED:
      "bg-amber-500/15 text-amber-300 border border-amber-500/40",
    NON_COMPLIANT:
      "bg-rose-500/15 text-rose-300 border border-rose-500/40",
  };
  const dotStyles: Record<CisStatus, string> = {
    COMPLIANT: "bg-emerald-400",
    DRIFT_DETECTED: "bg-amber-400",
    NON_COMPLIANT: "bg-rose-400",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide ${styles[status]}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${dotStyles[status]}`} />
      {status.replace("_", " ")}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const normalized = severity.toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
    HIGH: "bg-orange-500/20 text-orange-300 border border-orange-500/40",
    MEDIUM: "bg-amber-500/20 text-amber-300 border border-amber-500/40",
    LOW: "bg-sky-500/20 text-sky-300 border border-sky-500/40",
  };

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-bold uppercase tracking-wider ${
        styles[normalized] || "bg-slate-700 text-slate-200"
      }`}
    >
      {normalized}
    </span>
  );
};

export const BlastRadiusBadge: React.FC<{ blastRadius: string }> = ({
  blastRadius,
}) => {
  const styles: Record<string, string> = {
    ROOT_ACCOUNT_COMPROMISE:
      "bg-rose-950/70 text-rose-300 border border-rose-500/30",
    CLUSTER_ADMIN_ESCALATION:
      "bg-fuchsia-950/60 text-fuchsia-300 border border-fuchsia-500/30",
    ACCOUNT_WIDE_WILDCARD:
      "bg-amber-950/60 text-amber-300 border border-amber-500/30",
    PUBLIC_INTERNET:
      "bg-cyan-950/60 text-cyan-300 border border-cyan-500/30",
    UNENCRYPTED_DATA_AT_REST:
      "bg-indigo-950/60 text-indigo-300 border border-indigo-500/30",
  };

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono ${
        styles[blastRadius] || "bg-slate-800 text-slate-300 border border-slate-700"
      }`}
    >
      {blastRadius}
    </span>
  );
};

export const FindingStatusBadge: React.FC<{ status: FindingStatus }> = ({
  status,
}) => {
  const styles: Record<FindingStatus, string> = {
    OPEN: "bg-rose-500/15 text-rose-300 border border-rose-500/30",
    REMEDIATED:
      "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30",
    SUPPRESSED: "bg-slate-700/60 text-slate-300 border border-slate-600",
  };

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold ${styles[status]}`}
    >
      {status}
    </span>
  );
};
