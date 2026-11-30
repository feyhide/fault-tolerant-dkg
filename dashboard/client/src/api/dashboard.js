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

async function parseResponse(response) {
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'Request failed');
  return payload;
}

export async function request(path) {
  return parseResponse(await fetch(path));
}

export async function post(path, body = {}) {
  return parseResponse(await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }));
}
