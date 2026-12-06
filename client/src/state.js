import { configureStore, createSlice } from '@reduxjs/toolkit';

const token = localStorage.getItem('kanban-token');
const session = createSlice({ name: 'session', initialState: { token, user: JSON.parse(localStorage.getItem('kanban-user') || 'null') }, reducers: {
  signedIn(state, action) { state.token = action.payload.token; state.user = action.payload.user; localStorage.setItem('kanban-token', state.token); localStorage.setItem('kanban-user', JSON.stringify(state.user)); },
  signedOut(state) { state.token = null; state.user = null; localStorage.removeItem('kanban-token'); localStorage.removeItem('kanban-user'); }
} });
const board = createSlice({ name: 'board', initialState: { workspaces: [], activeWorkspace: null, tasks: [], members: [], view: 'board' }, reducers: {
  setWorkspaces(state, action) { state.workspaces = action.payload; if (!state.activeWorkspace || !action.payload.some(w => w.id === state.activeWorkspace.id)) state.activeWorkspace = action.payload[0] || null; },
  setWorkspace(state, action) {
    const changedWorkspace = state.activeWorkspace?.id !== action.payload?.id;
    state.activeWorkspace = action.payload;
    if (changedWorkspace) {
      state.tasks = [];
      state.members = [];
    }
  },
  removeWorkspace(state, action) {
    state.workspaces = state.workspaces.filter(workspace => workspace.id !== action.payload);
    if (state.activeWorkspace?.id === action.payload) {
      state.activeWorkspace = state.workspaces[0] || null;
      state.tasks = [];
      state.members = [];
      state.view = 'board';
    }
  },
  setTasks(state, action) { state.tasks = action.payload; },
  setMembers(state, action) { state.members = action.payload; },
  setView(state, action) { state.view = action.payload; },
  taskCreated(state, action) { if (!state.tasks.some(t => t.id === action.payload.id)) state.tasks.push(action.payload); },
  taskUpdated(state, action) { const i = state.tasks.findIndex(t => t.id === action.payload.id); if (i >= 0) state.tasks[i] = action.payload; else state.tasks.push(action.payload); },
  taskDeleted(state, action) { state.tasks = state.tasks.filter(t => t.id !== action.payload.id); },
  moveTask(state, action) { const { id, status, position } = action.payload; const task = state.tasks.find(t => t.id === id); if (task) { task.status = status; task.position = position; } }
} });
export const sessionActions = session.actions;
export const boardActions = board.actions;
export const store = configureStore({ reducer: { session: session.reducer, board: board.reducer } });
