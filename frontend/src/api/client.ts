import type {
  ArtifactType,
  FindingPatchOut,
  FindingStatus,
  HealthOut,
  PresetName,
  ScanOut,
} from "../types/cspm";

const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || "http://localhost:8000"
).replace(/\/$/, "");

async function handleResponse<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      if (errBody && typeof errBody.detail === "string") {
        detail = errBody.detail;
      }
    } catch {
      // keep status text
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export async function fetchHealth(): Promise<HealthOut> {
  const resp = await fetch(`${API_BASE_URL}/health`);
  return handleResponse<HealthOut>(resp);
}

export async function fetchScans(): Promise<ScanOut[]> {
  const resp = await fetch(`${API_BASE_URL}/api/v1/scans`);
  return handleResponse<ScanOut[]>(resp);
}

export async function fetchScan(scanId: string): Promise<ScanOut> {
  const resp = await fetch(`${API_BASE_URL}/api/v1/scans/${scanId}`);
  return handleResponse<ScanOut>(resp);
}

export async function runAuditScan(payload: {
  environment_name?: string;
  artifact_type?: ArtifactType;
  content?: string;
  preset?: PresetName;
}): Promise<ScanOut> {
  const resp = await fetch(`${API_BASE_URL}/api/v1/scans/audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return handleResponse<ScanOut>(resp);
}

export async function uploadEmlAlert(
  file: File,
  environmentName: string
): Promise<ScanOut> {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("environment_name", environmentName);

  const resp = await fetch(`${API_BASE_URL}/api/v1/scans/audit-eml`, {
    method: "POST",
    body: formData,
  });
  return handleResponse<ScanOut>(resp);
}

export async function updateFindingStatus(
  findingId: string,
  status: FindingStatus
): Promise<FindingPatchOut> {
  const resp = await fetch(`${API_BASE_URL}/api/v1/findings/${findingId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  return handleResponse<FindingPatchOut>(resp);
}
