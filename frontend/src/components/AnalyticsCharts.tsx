import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Flame, ShieldAlert } from "lucide-react";
import type { ScanOut } from "../types/cspm";

interface AnalyticsChartsProps {
  scans: ScanOut[];
}

const FRAMEWORKS = [
  "CIS_AWS_V3",
  "CIS_K8S_V1.8",
  "NIST_800_53",
  "AWS_WELL_ARCHITECTED",
];

const BLAST_RADII = [
  "PUBLIC_INTERNET",
  "CLUSTER_ADMIN_ESCALATION",
  "ACCOUNT_WIDE_WILDCARD",
  "ROOT_ACCOUNT_COMPROMISE",
  "UNENCRYPTED_DATA_AT_REST",
];

export const AnalyticsCharts: React.FC<AnalyticsChartsProps> = ({ scans }) => {
  const allFindings = scans.flatMap((s) => s.findings);
  const openFindings = allFindings.filter((f) => f.status === "OPEN");

  const frameworkData = FRAMEWORKS.map((fw) => {
    const subset = openFindings.filter((f) => f.framework === fw);
    return {
      framework: fw.replace("_", " "),
      CRITICAL: subset.filter((f) => f.severity === "CRITICAL").length,
      HIGH: subset.filter((f) => f.severity === "HIGH").length,
      MEDIUM: subset.filter((f) => f.severity === "MEDIUM").length,
    };
  });

  const maxBlastCount = Math.max(
    1,
    ...BLAST_RADII.map(
      (br) => openFindings.filter((f) => f.blast_radius === br).length
    )
  );

  const blastColors: Record<string, string> = {
    PUBLIC_INTERNET: "bg-cyan-500",
    CLUSTER_ADMIN_ESCALATION: "bg-fuchsia-500",
    ACCOUNT_WIDE_WILDCARD: "bg-amber-500",
    ROOT_ACCOUNT_COMPROMISE: "bg-rose-500",
    UNENCRYPTED_DATA_AT_REST: "bg-indigo-500",
  };

  return (
    <section className="grid grid-cols-1 lg:grid-cols-5 gap-4">
      <div className="lg:col-span-3 bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <h3 className="text-sm font-semibold text-white">
              Open Findings by Framework & Severity
            </h3>
          </div>
          <span className="text-xs text-slate-400">
            {openFindings.length} open findings
          </span>
        </div>

        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={frameworkData}
              margin={{ top: 8, right: 12, left: -16, bottom: 4 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis
                dataKey="framework"
                tick={{ fill: "#94a3b8", fontSize: 11 }}
                axisLine={{ stroke: "#334155" }}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: "#94a3b8", fontSize: 11 }}
                axisLine={{ stroke: "#334155" }}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#090D16",
                  borderColor: "#334155",
                  borderRadius: "8px",
                  color: "#f1f5f9",
                  fontSize: "12px",
                }}
              />
              <Legend wrapperStyle={{ fontSize: "12px", color: "#cbd5e1" }} />
              <Bar dataKey="CRITICAL" stackId="a" fill="#f43f5e" radius={[0, 0, 0, 0]} />
              <Bar dataKey="HIGH" stackId="a" fill="#f97316" radius={[0, 0, 0, 0]} />
              <Bar dataKey="MEDIUM" stackId="a" fill="#eab308" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="lg:col-span-2 bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Flame className="w-4 h-4 text-rose-400" />
              <h3 className="text-sm font-semibold text-white">
                Blast-Radius Exposure Breakdown
              </h3>
            </div>
            <span className="text-xs text-slate-400">Open risk vectors</span>
          </div>

          <div className="space-y-3.5">
            {BLAST_RADII.map((br) => {
              const count = openFindings.filter((f) => f.blast_radius === br).length;
              const pct = Math.round((count / maxBlastCount) * 100);
              return (
                <div key={br} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-slate-300">{br}</span>
                    <span className="font-semibold text-white">{count}</span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-[#090D16] overflow-hidden border border-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        blastColors[br] || "bg-sky-500"
                      }`}
                      style={{ width: `${count > 0 ? Math.max(8, pct) : 0}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <p className="mt-4 text-[11px] text-slate-500 border-t border-slate-800 pt-3">
          Prowler-inspired multipliers weight root & cluster-admin escalation vectors highest in CIS posture scoring.
        </p>
      </div>
    </section>
  );
};
