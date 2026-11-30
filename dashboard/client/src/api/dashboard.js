export const initialState = {
  config: { totalNodes: 5, threshold: 3 },
  clusterRunning: false,
  onlineNodes: 0,
  availableSigners: 0,
  canSign: false,
  nodes: [],
  dkg: { complete: false, publicKey: null, contributors: [], ejected: [], unavailable: [] },
  signature: null,
  job: { state: 'idle', phase: null, error: null },
  events: [],
};

export async function request(path, body) {
  const response = await fetch(path, body ? {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  } : undefined);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'Request failed');
  return payload;
}
