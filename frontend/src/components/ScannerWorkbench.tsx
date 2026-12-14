import React, { useRef, useState } from "react";
import { FileUp, Play, Sparkles, Terminal } from "lucide-react";
import {
  PRESET_DEFINITIONS,
  type ArtifactType,
  type PresetDefinition,
  type PresetName,
} from "../types/cspm";

interface ScannerWorkbenchProps {
  isScanning: boolean;
  onRunAudit: (payload: {
    environment_name?: string;
    artifact_type?: ArtifactType;
    content?: string;
    preset?: PresetName;
  }) => Promise<void>;
  onUploadEml: (file: File, environmentName: string) => Promise<void>;
}

export const ScannerWorkbench: React.FC<ScannerWorkbenchProps> = ({
  isScanning,
  onRunAudit,
  onUploadEml,
}) => {
  const [environmentName, setEnvironmentName] = useState<string>(
    PRESET_DEFINITIONS[0].environment_name
  );
  const [artifactType, setArtifactType] = useState<ArtifactType>(
    PRESET_DEFINITIONS[0].artifact_type
  );
  const [content, setContent] = useState<string>(
    PRESET_DEFINITIONS[0].sample_content
  );
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handlePresetClick = async (presetDef: PresetDefinition) => {
    setEnvironmentName(presetDef.environment_name);
    setArtifactType(presetDef.artifact_type);
    setContent(presetDef.sample_content);
    await onRunAudit({
      preset: presetDef.preset,
      environment_name: presetDef.environment_name,
    });
  };

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) return;
    await onRunAudit({
      environment_name: environmentName.trim() || "custom-cloud-env",
      artifact_type: artifactType,
      content,
    });
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await onUploadEml(file, environmentName.trim() || "aws-guardduty-alert-ingest");
    e.target.value = "";
  };

  return (
    <section className="bg-[#111827] border border-slate-800/90 rounded-xl p-5 shadow-lg space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <h2 className="text-base font-semibold text-white">
              Live IaC, IAM & Cloud Alert Scanner Workbench
            </h2>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Run deterministic Checkov/Prowler policy checks or ingest RFC-5322 AWS GuardDuty/CloudTrail .eml notifications.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".eml,.txt,message/rfc822"
            onChange={handleFileChange}
            className="hidden"
          />
          <button
            type="button"
            disabled={isScanning}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition disabled:opacity-50"
          >
            <FileUp className="w-3.5 h-3.5 text-sky-400" />
            Upload .eml Alert
          </button>
        </div>
      </div>

      {/* One-click Presets */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400 mr-1">
          <Sparkles className="w-3.5 h-3.5 text-amber-400" />
          Presets:
        </span>
        {PRESET_DEFINITIONS.map((p) => (
          <button
            key={p.preset}
            type="button"
            disabled={isScanning}
            onClick={() => handlePresetClick(p)}
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#090D16] hover:bg-slate-800/90 border border-slate-700/80 hover:border-emerald-500/50 text-xs text-slate-200 transition disabled:opacity-50"
          >
            <span className="font-medium">{p.label}</span>
            <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 font-mono">
              {p.badge}
            </span>
          </button>
        ))}
      </div>

      {/* Interactive Editor Form */}
      <form onSubmit={handleCustomSubmit} className="space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">
              Environment / Workload Name
            </label>
            <input
              type="text"
              value={environmentName}
              onChange={(e) => setEnvironmentName(e.target.value)}
              placeholder="e.g. prod-aws-storage-net"
              className="w-full rounded-lg bg-[#090D16] border border-slate-700 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">
              Artifact Engine
            </label>
            <select
              value={artifactType}
              onChange={(e) => setArtifactType(e.target.value as ArtifactType)}
              className="w-full rounded-lg bg-[#090D16] border border-slate-700 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            >
              <option value="TERRAFORM_HCL">TERRAFORM_HCL</option>
              <option value="KUBERNETES_YAML">KUBERNETES_YAML</option>
              <option value="AWS_IAM_POLICY">AWS_IAM_POLICY</option>
              <option value="CLOUD_ALERT_EML">CLOUD_ALERT_EML</option>
            </select>
          </div>

          <div className="flex items-end">
            <button
              type="submit"
              disabled={isScanning || !content.trim()}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm px-4 py-2 transition shadow-md shadow-emerald-950/50 disabled:opacity-50"
            >
              <Play className="w-4 h-4" />
              {isScanning ? "Evaluating Policies..." : "Run Posture Audit"}
            </button>
          </div>
        </div>

        <textarea
          value={content}
          onChange={(e) => setContent(e.target.value)}
          rows={8}
          spellCheck={false}
          placeholder="Paste Terraform HCL, Kubernetes YAML, AWS IAM JSON policy, or raw RFC-5322 .eml alert payload..."
          className="w-full rounded-lg bg-[#090D16] border border-slate-700/90 p-3 font-mono text-xs leading-relaxed text-emerald-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
        />
      </form>
    </section>
  );
};
