import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { Server } from 'socket.io';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
const app = express();
const httpServer = createServer(app);
const origin = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
const io = new Server(httpServer, { cors: { origin, methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] } });
const PORT = Number(process.env.PORT || 4000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error('JWT_SECRET is required. Set it in server/.env.');

app.use(cors({ origin }));
app.use(express.json({ limit: '1mb' }));
app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

const safeUser = ({ id, name, email, createdAt }) => ({ id, name, email, createdAt });
const hashInviteToken = (token) => createHash('sha256').update(token).digest('hex');
const issueToken = (user) => jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: '7d' });
const asyncRoute = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function authenticate(req, res, next) {
  const token = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  try { req.userId = jwt.verify(token, JWT_SECRET).sub; next(); }
  catch { return res.status(401).json({ error: 'Invalid or expired token.' }); }
}

async function membership(userId, workspaceId) {
  return prisma.workspaceMember.findUnique({ where: { workspaceId_userId: { workspaceId, userId } } });
}
async function requireWorkspace(req, res, next) {
  const workspaceId = req.params.id || req.body.workspaceId || req.params.workspaceId;
  const member = workspaceId && await membership(req.userId, workspaceId);
  if (!member) return res.status(403).json({ error: 'You do not have access to this workspace.' });
  req.workspaceId = workspaceId;
  req.member = member;
  next();
}
async function taskInWorkspace(taskId, userId) {
  const task = await prisma.task.findUnique({ where: { id: taskId } });
  if (!task) return { error: 'not_found' };
  const member = await membership(userId, task.workspaceId);
  if (!member) return { error: 'forbidden' };
  return { task, member };
}
function taskEvent(task, event) { io.to(`workspace:${task.workspaceId}`).emit(event, task); }

app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (name.length < 2 || !/^\S+@\S+\.\S+$/.test(email) || password.length < 8)
    return res.status(400).json({ error: 'Enter a name, valid email, and password with at least 8 characters.' });
  const passwordHash = await bcrypt.hash(password, 12);
  try {
    const user = await prisma.user.create({ data: { name, email, passwordHash } });
    res.status(201).json({ token: issueToken(user), user: safeUser(user) });
  } catch (error) {
    if (error.code === 'P2002') return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  }
}));
app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(String(req.body.password || ''), user.passwordHash)))
    return res.status(401).json({ error: 'Email or password is incorrect.' });
  res.json({ token: issueToken(user), user: safeUser(user) });
}));

app.get('/api/invite-links/:token', asyncRoute(async (req, res) => {
  const workspace = await prisma.workspace.findFirst({
    where: { inviteTokenHash: hashInviteToken(req.params.token), inviteExpiresAt: { gt: new Date() } },
    select: { id: true, name: true }
  });
  if (!workspace) return res.status(404).json({ error: 'This invite link is invalid, expired, or has been revoked.' });
  res.json({ workspace });
}));

app.use('/api', authenticate);
app.get('/api/me', asyncRoute(async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.userId } });
  if (!user) return res.status(401).json({ error: 'Account not found.' });
  res.json({ user: safeUser(user) });
}));

app.get('/api/workspaces', asyncRoute(async (req, res) => {
  const rows = await prisma.workspaceMember.findMany({ where: { userId: req.userId }, include: { workspace: true }, orderBy: { workspace: { createdAt: 'desc' } } });
  res.json(rows.map(({ workspace, role }) => ({ ...workspace, role })));
}));
app.post('/api/workspaces', asyncRoute(async (req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name) return res.status(400).json({ error: 'Workspace name is required.' });
  const memberships = await prisma.workspaceMember.findMany({ where: { userId: req.userId }, select: { role: true } });
  if (memberships.length && !memberships.some(({ role }) => role === 'ADMIN'))
    return res.status(403).json({ error: 'Workspace Members cannot create workspaces. Ask an Admin to promote you if you need to create one.' });
  const workspace = await prisma.workspace.create({ data: { name, ownerId: req.userId, members: { create: { userId: req.userId, role: 'ADMIN' } } } });
  res.status(201).json({ ...workspace, role: 'ADMIN' });
}));
app.delete('/api/workspaces/:id', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  const workspace = await prisma.workspace.findUnique({ where: { id: req.workspaceId }, select: { ownerId: true } });
  if (req.member.role !== 'ADMIN' && workspace?.ownerId !== req.userId)
    return res.status(403).json({ error: 'Only workspace admins or the workspace owner can delete a workspace.' });
  const deleted = await prisma.workspace.delete({ where: { id: req.workspaceId } });
  io.to(`workspace:${deleted.id}`).emit('workspace_deleted', { workspaceId: deleted.id });
  res.status(204).end();
}));
app.get('/api/workspaces/:id/members', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  const rows = await prisma.workspaceMember.findMany({ where: { workspaceId: req.workspaceId }, include: { user: { select: { id: true, name: true, email: true } } }, orderBy: { user: { name: 'asc' } } });
  res.json(rows.map(({ user, role }) => ({ ...user, role })));
}));
app.post('/api/workspaces/:id/members', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  if (req.member.role !== 'ADMIN') return res.status(403).json({ error: 'Only workspace admins can manage members.' });
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.status(404).json({ error: 'No registered account has that email.' });
  try {
    const member = await prisma.workspaceMember.create({ data: { workspaceId: req.workspaceId, userId: user.id, role: req.body.role === 'ADMIN' ? 'ADMIN' : 'MEMBER' }, include: { user: { select: { id: true, name: true, email: true } } } });
    res.status(201).json({ ...member.user, role: member.role });
  } catch (error) { if (error.code === 'P2002') return res.status(409).json({ error: 'This person is already a member.' }); throw error; }
}));
app.post('/api/workspaces/:id/invite-link', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  if (req.member.role !== 'ADMIN') return res.status(403).json({ error: 'Only workspace admins can create invite links.' });
  const token = randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
  await prisma.workspace.update({ where: { id: req.workspaceId }, data: { inviteTokenHash: hashInviteToken(token), inviteExpiresAt: expiresAt } });
  const clientOrigin = (process.env.CLIENT_ORIGIN || 'http://localhost:5173').replace(/\/+$/, '');
  res.status(201).json({ inviteUrl: `${clientOrigin}/invite/${token}`, expiresAt });
}));
app.delete('/api/workspaces/:id/invite-link', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  if (req.member.role !== 'ADMIN') return res.status(403).json({ error: 'Only workspace admins can revoke invite links.' });
  await prisma.workspace.update({ where: { id: req.workspaceId }, data: { inviteTokenHash: null, inviteExpiresAt: null } });
  res.status(204).end();
}));
app.post('/api/invite-links/:token/accept', asyncRoute(async (req, res) => {
  const workspace = await prisma.workspace.findFirst({
    where: { inviteTokenHash: hashInviteToken(req.params.token), inviteExpiresAt: { gt: new Date() } },
    select: { id: true, name: true }
  });
  if (!workspace) return res.status(404).json({ error: 'This invite link is invalid, expired, or has been revoked.' });
  if (!req.userId) return res.status(401).json({ error: 'Sign in before accepting this invite.' });
  const existing = await membership(req.userId, workspace.id);
  if (!existing) {
    try { await prisma.workspaceMember.create({ data: { workspaceId: workspace.id, userId: req.userId, role: 'MEMBER' } }); }
    catch (error) { if (error.code !== 'P2002') throw error; }
  }
  res.json({ workspace, alreadyMember: Boolean(existing) });
}));
app.patch('/api/workspaces/:id/members/:userId', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  if (req.member.role !== 'ADMIN') return res.status(403).json({ error: 'Only workspace admins can manage members.' });
  const role = req.body.role === 'ADMIN' ? 'ADMIN' : req.body.role === 'MEMBER' ? 'MEMBER' : null;
  if (!role) return res.status(400).json({ error: 'Role must be ADMIN or MEMBER.' });
  const workspace = await prisma.workspace.findUnique({ where: { id: req.workspaceId }, select: { ownerId: true } });
  if (req.params.userId === workspace?.ownerId && role !== 'ADMIN') return res.status(400).json({ error: 'The workspace owner must remain an Admin.' });
  const updated = await prisma.workspaceMember.updateMany({ where: { workspaceId: req.workspaceId, userId: req.params.userId }, data: { role } });
  if (!updated.count) return res.status(404).json({ error: 'Member not found.' });
  res.json({ ok: true });
}));
app.delete('/api/workspaces/:id/members/:userId', authenticate, requireWorkspace, asyncRoute(async (req, res) => {
  if (req.member.role !== 'ADMIN') return res.status(403).json({ error: 'Only workspace admins can manage members.' });
  const workspace = await prisma.workspace.findUnique({ where: { id: req.workspaceId }, select: { ownerId: true } });
  if (req.params.userId === workspace?.ownerId) return res.status(400).json({ error: 'The workspace owner cannot be removed.' });
  const removed = await prisma.workspaceMember.deleteMany({ where: { workspaceId: req.workspaceId, userId: req.params.userId } });
  if (!removed.count) return res.status(404).json({ error: 'Member not found.' });
  for (const socket of await io.fetchSockets()) if (socket.userId === req.params.userId) socket.leave(`workspace:${req.workspaceId}`);
  res.status(204).end();
}));

const statusMap = { Pending: 'PENDING', Processing: 'PROCESSING', Done: 'DONE', PENDING: 'PENDING', PROCESSING: 'PROCESSING', DONE: 'DONE' };
const priorityMap = { Low: 'LOW', Medium: 'MEDIUM', High: 'HIGH', LOW: 'LOW', MEDIUM: 'MEDIUM', HIGH: 'HIGH' };
const taskInclude = { assignee: { select: { id: true, name: true, email: true } }, subtasks: true, comments: { include: { user: { select: { id: true, name: true } } }, orderBy: { createdAt: 'asc' } } };
const serializeTask = (task) => ({ ...task, status: ({ PENDING: 'Pending', PROCESSING: 'Processing', DONE: 'Done' })[task.status], priority: ({ LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High' })[task.priority] });

app.get('/api/workspaces/:id/tasks', requireWorkspace, asyncRoute(async (req, res) => {
  const tasks = await prisma.task.findMany({ where: { workspaceId: req.workspaceId }, include: taskInclude, orderBy: [{ status: 'asc' }, { position: 'asc' }, { createdAt: 'asc' }] });
  res.json(tasks.map(serializeTask));
}));
app.get('/api/tasks/search', asyncRoute(async (req, res) => {
  const term = String(req.query.q || '').trim();
  if (term.length < 2) return res.json([]);
  const memberships = await prisma.workspaceMember.findMany({ where: { userId: req.userId }, select: { workspaceId: true } });
  const workspaceIds = memberships.map(member => member.workspaceId);
  if (!workspaceIds.length) return res.json([]);
  const matchingAssignees = await prisma.user.findMany({ where: { name: { contains: term, mode: 'insensitive' } }, select: { id: true } });
  const tasks = await prisma.task.findMany({
    where: {
      workspaceId: { in: workspaceIds },
      OR: [
        { title: { contains: term, mode: 'insensitive' } },
        { description: { contains: term, mode: 'insensitive' } },
        ...(matchingAssignees.length ? [{ assigneeId: { in: matchingAssignees.map(user => user.id) } }] : [])
      ]
    },
    include: { ...taskInclude, workspace: { select: { id: true, name: true } } },
    orderBy: { updatedAt: 'desc' },
    take: 25
  });
  res.json(tasks.map(task => ({ ...serializeTask(task), workspace: task.workspace })));
}));
app.post('/api/tasks', requireWorkspace, asyncRoute(async (req, res) => {
  const title = String(req.body.title || '').trim();
  if (!title) return res.status(400).json({ error: 'Task title is required.' });
  const status = statusMap[req.body.status || 'Pending'];
  const priority = priorityMap[req.body.priority || 'Medium'];
  if (!status || !priority) return res.status(400).json({ error: 'Invalid status or priority.' });
  const position = await prisma.task.count({ where: { workspaceId: req.workspaceId, status } });
  const task = await prisma.task.create({ data: { title, description: String(req.body.description || ''), workspaceId: req.workspaceId, status, priority, position, dueDate: req.body.dueDate ? new Date(req.body.dueDate) : null, assigneeId: req.body.assigneeId || null, completedAt: status === 'DONE' ? new Date() : null }, include: taskInclude });
  const output = serializeTask(task); taskEvent(output, 'task_created'); res.status(201).json(output);
}));
app.put('/api/tasks/:id', authenticate, asyncRoute(async (req, res) => {
  const access = await taskInWorkspace(req.params.id, req.userId);
  if (access.error) return res.status(access.error === 'forbidden' ? 403 : 404).json({ error: access.error === 'forbidden' ? 'Workspace access denied.' : 'Task not found.' });
  const current = access.task;
  const status = req.body.status !== undefined ? statusMap[req.body.status] : current.status;
  const priority = req.body.priority !== undefined ? priorityMap[req.body.priority] : current.priority;
  if (!status || !priority) return res.status(400).json({ error: 'Invalid status or priority.' });
  if (req.body.assigneeId) {
    const assigned = await membership(req.body.assigneeId, current.workspaceId);
    if (!assigned) return res.status(400).json({ error: 'Assignee must be a workspace member.' });
  }
  const title = req.body.title === undefined ? current.title : String(req.body.title).trim();
  if (!title) return res.status(400).json({ error: 'Task title is required.' });
  const task = await prisma.$transaction(async (tx) => {
    const moved = status !== current.status;
    const targetPeers = await tx.task.findMany({
      where: { workspaceId: current.workspaceId, status, id: { not: current.id } },
      orderBy: [{ position: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }]
    });
    const requestedPosition = Number.isInteger(req.body.position) ? req.body.position : Number.isInteger(req.body.order) ? req.body.order : moved ? targetPeers.length : current.position;
    const position = Math.min(Math.max(requestedPosition, 0), targetPeers.length);
    const orderedIds = targetPeers.map(peer => peer.id);
    orderedIds.splice(position, 0, current.id);
    const updated = await tx.task.update({ where: { id: current.id }, data: {
      title, description: req.body.description === undefined ? current.description : String(req.body.description), status, priority,
      dueDate: req.body.dueDate === undefined ? current.dueDate : req.body.dueDate ? new Date(req.body.dueDate) : null,
      assigneeId: req.body.assigneeId === undefined ? current.assigneeId : req.body.assigneeId || null,
      position, completedAt: status === 'DONE' ? current.completedAt || new Date() : null
    } });
    for (let index = 0; index < orderedIds.length; index++) {
      if (orderedIds[index] !== updated.id) await tx.task.update({ where: { id: orderedIds[index] }, data: { position: index } });
    }
    const refreshed = await tx.task.findUnique({ where: { id: current.id }, include: taskInclude });
    if (current.status !== status) {
      const remaining = await tx.task.findMany({ where: { workspaceId: current.workspaceId, status: current.status }, orderBy: [{ position: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }] });
      for (let index = 0; index < remaining.length; index++) await tx.task.update({ where: { id: remaining[index].id }, data: { position: index } });
    }
    return refreshed;
  });
  const output = serializeTask(task); taskEvent(output, 'task_updated'); res.json(output);
}));
app.delete('/api/tasks/:id', authenticate, asyncRoute(async (req, res) => {
  const access = await taskInWorkspace(req.params.id, req.userId);
  if (access.error) return res.status(access.error === 'forbidden' ? 403 : 404).json({ error: access.error === 'forbidden' ? 'Workspace access denied.' : 'Task not found.' });
  await prisma.$transaction(async (tx) => {
    await tx.task.delete({ where: { id: req.params.id } });
    const remaining = await tx.task.findMany({ where: { workspaceId: access.task.workspaceId, status: access.task.status }, orderBy: [{ position: 'asc' }, { createdAt: 'asc' }, { id: 'asc' }] });
    for (let index = 0; index < remaining.length; index++) await tx.task.update({ where: { id: remaining[index].id }, data: { position: index } });
  });
  io.to(`workspace:${access.task.workspaceId}`).emit('task_deleted', { id: req.params.id, workspaceId: access.task.workspaceId, title: access.task.title });
  res.status(204).end();
}));
app.post('/api/tasks/:id/subtasks', authenticate, asyncRoute(async (req, res) => {
  const access = await taskInWorkspace(req.params.id, req.userId);
  if (access.error) return res.status(access.error === 'forbidden' ? 403 : 404).json({ error: 'Task is not accessible.' });
  const title = String(req.body.title || '').trim(); if (!title) return res.status(400).json({ error: 'Subtask title is required.' });
  const subtask = await prisma.subtask.create({ data: { title, taskId: req.params.id } });
  const task = serializeTask(await prisma.task.findUnique({ where: { id: req.params.id }, include: taskInclude })); taskEvent(task, 'task_updated'); res.status(201).json(subtask);
}));
app.patch('/api/subtasks/:id', authenticate, asyncRoute(async (req, res) => {
  const subtask = await prisma.subtask.findUnique({ where: { id: req.params.id }, include: { task: true } });
  if (!subtask) return res.status(404).json({ error: 'Subtask not found.' });
  if (!(await membership(req.userId, subtask.task.workspaceId))) return res.status(403).json({ error: 'Workspace access denied.' });
  const updated = await prisma.subtask.update({ where: { id: subtask.id }, data: { isCompleted: Boolean(req.body.isCompleted) } });
  const task = serializeTask(await prisma.task.findUnique({ where: { id: subtask.taskId }, include: taskInclude })); taskEvent(task, 'task_updated'); res.json(updated);
}));
app.post('/api/tasks/:id/comments', authenticate, asyncRoute(async (req, res) => {
  const access = await taskInWorkspace(req.params.id, req.userId);
  if (access.error) return res.status(access.error === 'forbidden' ? 403 : 404).json({ error: 'Task is not accessible.' });
  const content = String(req.body.content || '').trim(); if (!content) return res.status(400).json({ error: 'Comment cannot be empty.' });
  const comment = await prisma.comment.create({ data: { content, taskId: req.params.id, userId: req.userId }, include: { user: { select: { id: true, name: true } } } });
  res.status(201).json(comment);
}));

app.get('/api/workspaces/:id/analytics', requireWorkspace, asyncRoute(async (req, res) => {
  const tasks = await prisma.task.findMany({ where: { workspaceId: req.workspaceId }, include: { assignee: { select: { id: true, name: true } } } });
  const counts = { Pending: 0, Processing: 0, Done: 0 };
  const completed = {}; const assignees = new Map(); const now = new Date(); let overdue = 0;
  for (const task of tasks) {
    const status = ({ PENDING: 'Pending', PROCESSING: 'Processing', DONE: 'Done' })[task.status]; counts[status]++;
    if (task.status !== 'DONE' && task.dueDate && task.dueDate < now) overdue++;
    if (task.status === 'DONE' && task.completedAt) { const key = task.completedAt.toISOString().slice(0, 10); completed[key] = (completed[key] || 0) + 1; }
    const label = task.assignee?.name || 'Unassigned'; assignees.set(label, (assignees.get(label) || 0) + 1);
  }
  const completion = tasks.length ? Math.round(counts.Done / tasks.length * 100) : 0;
  res.json({ total: tasks.length, counts, completion, overdue, completedOverTime: Object.entries(completed).sort(([a], [b]) => a.localeCompare(b)).map(([date, count]) => ({ date, count })), byAssignee: [...assignees].map(([name, count]) => ({ name, count })) });
}));

io.use((socket, next) => {
  try { socket.userId = jwt.verify(socket.handshake.auth?.token || '', JWT_SECRET).sub; next(); }
  catch { next(new Error('Unauthorized')); }
});
io.on('connection', (socket) => {
  socket.on('workspace:join', async (workspaceId) => {
    if (typeof workspaceId !== 'string' || !(await membership(socket.userId, workspaceId))) return;
    socket.join(`workspace:${workspaceId}`);
  });
});

app.use((err, _req, res, _next) => {
  console.error(err);
  if (err.code === 'P2003') return res.status(400).json({ error: 'Related record does not exist.' });
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

httpServer.listen(PORT, () => console.log(`Kanban API listening on http://localhost:${PORT}`));
process.on('SIGINT', async () => { await prisma.$disconnect(); httpServer.close(() => process.exit(0)); });
