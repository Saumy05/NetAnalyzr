// Client for the FastAPI backend. In dev, Vite proxies /api to localhost:8000;
// in production set VITE_API_URL to the backend's origin.
const BASE = import.meta.env?.VITE_API_URL ?? '';

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function request(path, options) {
  let res;
  try {
    res = await fetch(BASE + path, options);
  } catch {
    throw new ApiError('Cannot reach the backend. Is it running on port 8000?', 0);
  }
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = await res.json();
      message = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch { /* keep statusText */ }
    throw new ApiError(message, res.status);
  }
  return res.json();
}

export const getHealth = () => request('/api/health');
export const runDemo = () => request('/api/demo', { method: 'POST' });

export function analyzeCapture(file) {
  const form = new FormData();
  form.append('file', file, file.name);
  return request('/api/analyze', { method: 'POST', body: form });
}
