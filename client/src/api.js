import { io } from 'socket.io-client';
const API = import.meta.env.VITE_API_URL || 'http://localhost:4000';
export async function api(path, options = {}) {
  const token = localStorage.getItem('kanban-token');
  const response = await fetch(`${API}/api${path}`, { ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...options.headers } });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Request failed.');
  return data;
}
export const socketFor = (token) => io(API, { auth: { token }, transports: ['websocket', 'polling'] });
