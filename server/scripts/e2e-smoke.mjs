import 'dotenv/config';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PrismaClient } from '@prisma/client';
import { io } from 'socket.io-client';

const prisma = new PrismaClient();
const base = process.env.TEST_API_URL || 'http://localhost:4000';
const tag = randomUUID().replaceAll('-', '').slice(0, 12);
const testEmail = name => `flowboard-${name}-${tag}@example.test`;
const users = [];
const workspaces = [];
const checks = [];
let sockets = [];

async function request(path, { method = 'GET', body, token } = {}) {
  const response = await fetch(`${base}/api${path}`, {
    method,
    headers: {
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const data = response.status === 204 ? null : await response.json().catch(() => null);
  return { status: response.status, data };
}

async function check(name, run) {
  await run();
  checks.push(name);
  console.log(`PASS  ${name}`);
}

function assertStatus(result, status) {
  assert.equal(result.status, status, JSON.stringify(result.data));
}

function connectSocket(token) {
  return new Promise((resolve, reject) => {
    const socket = io(base, { auth: { token }, transports: ['websocket'], timeout: 5000, reconnection: false });
    sockets.push(socket);
    socket.once('connect', () => resolve(socket));
    socket.once('connect_error', reject);
  });
}

function nextEvent(socket, event, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { socket.off(event, onEvent); reject(new Error(`Timed out waiting for ${event}`)); }, timeoutMs);
    const onEvent = payload => { clearTimeout(timer); resolve(payload); };
    socket.once(event, onEvent);
  });
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const expectError = async (promise, status) => { const response = await promise; assertStatus(response, status); return response; };

try {
  const health = await fetch(`${base}/api/health`);
  assert.equal(health.status, 200);
  console.log('PASS  API health');
  checks.push('API health');

  await check('registration rejects invalid input', async () => {
    await expectError(request('/auth/register', { method: 'POST', body: { name: 'A', email: 'bad', password: 'short' } }), 400);
  });

  const adminReg = await request('/auth/register', { method: 'POST', body: { name: 'Smoke Admin', email: testEmail('admin'), password: 'Smoke-test-pass-2026!' } });
  assertStatus(adminReg, 201);
  users.push(adminReg.data.user.id);
  const adminToken = adminReg.data.token;
  assert.ok(adminToken);
  assert.equal(Object.hasOwn(adminReg.data.user, 'passwordHash'), false);
  await check('registration hashes credentials and returns safe user data', async () => {
    const stored = await prisma.user.findUnique({ where: { id: adminReg.data.user.id } });
    assert.ok(stored.passwordHash && stored.passwordHash !== 'Smoke-test-pass-2026!');
    assert.equal(Object.hasOwn(adminReg.data.user, 'passwordHash'), false);
  });
  await check('duplicate email registration returns 409', async () => {
    await expectError(request('/auth/register', { method: 'POST', body: { name: 'Duplicate', email: testEmail('admin'), password: 'Smoke-test-pass-2026!' } }), 409);
  });
  await check('login accepts correct credentials and rejects incorrect credentials', async () => {
    const login = await request('/auth/login', { method: 'POST', body: { email: testEmail('admin'), password: 'Smoke-test-pass-2026!' } });
    assertStatus(login, 200); assert.ok(login.data.token);
    await expectError(request('/auth/login', { method: 'POST', body: { email: testEmail('admin'), password: 'wrong-password' } }), 401);
  });
  await check('protected routes reject missing and invalid tokens', async () => {
    await expectError(request('/workspaces'), 401);
    await expectError(request('/workspaces', { token: 'not-a-jwt' }), 401);
  });
  await check('authenticated user profile returns safe account details', async () => {
    const me = await request('/me', { token: adminToken });
    assertStatus(me, 200); assert.equal(me.data.user.email, testEmail('admin'));
    assert.equal(Object.hasOwn(me.data.user, 'passwordHash'), false);
  });

  const workspaceResult = await request('/workspaces', { method: 'POST', token: adminToken, body: { name: `Smoke Workspace ${tag}` } });
  assertStatus(workspaceResult, 201);
  const workspace = workspaceResult.data;
  workspaces.push(workspace.id);
  await check('workspace creation assigns creator as Admin and lists workspace', async () => {
    assert.equal(workspace.role, 'ADMIN'); assert.equal(workspace.ownerId, adminReg.data.user.id);
    const list = await request('/workspaces', { token: adminToken }); assertStatus(list, 200);
    assert.ok(list.data.some(w => w.id === workspace.id && w.role === 'ADMIN'));
  });
  await check('workspace members are readable only by members', async () => {
    const members = await request(`/workspaces/${workspace.id}/members`, { token: adminToken });
    assertStatus(members, 200); assert.equal(members.data.length, 1); assert.equal(members.data[0].role, 'ADMIN');
  });

  const memberReg = await request('/auth/register', { method: 'POST', body: { name: 'Smoke Member', email: testEmail('member'), password: 'Smoke-test-pass-2026!' } });
  assertStatus(memberReg, 201); users.push(memberReg.data.user.id);
  const memberToken = memberReg.data.token;
  const outsiderReg = await request('/auth/register', { method: 'POST', body: { name: 'Smoke Outsider', email: testEmail('outsider'), password: 'Smoke-test-pass-2026!' } });
  assertStatus(outsiderReg, 201); users.push(outsiderReg.data.user.id);
  const outsiderToken = outsiderReg.data.token;
  await check('a new account with no workspace can create its first workspace and becomes Admin', async () => {
    const created = await request('/workspaces', { method: 'POST', token: outsiderToken, body: { name: `Smoke First Workspace ${tag}` } });
    assertStatus(created, 201); assert.equal(created.data.role, 'ADMIN'); workspaces.push(created.data.id);
  });
  await check('Admin can add members, duplicate membership is prevented, and roles can be changed', async () => {
    const add = await request(`/workspaces/${workspace.id}/members`, { method: 'POST', token: adminToken, body: { email: testEmail('member'), role: 'MEMBER' } });
    assertStatus(add, 201); assert.equal(add.data.role, 'MEMBER');
    await expectError(request(`/workspaces/${workspace.id}/members`, { method: 'POST', token: adminToken, body: { email: testEmail('member') } }), 409);
    assertStatus(await request(`/workspaces/${workspace.id}/members/${memberReg.data.user.id}`, { method: 'PATCH', token: adminToken, body: { role: 'ADMIN' } }), 200);
    assertStatus(await request(`/workspaces/${workspace.id}/members/${memberReg.data.user.id}`, { method: 'PATCH', token: adminToken, body: { role: 'MEMBER' } }), 200);
    await expectError(request(`/workspaces/${workspace.id}/members`, { method: 'POST', token: memberToken, body: { email: testEmail('outsider') } }), 403);
    await expectError(request('/workspaces', { method: 'POST', token: memberToken, body: { name: 'Member must not create this' } }), 403);
    await expectError(request(`/workspaces/${workspace.id}`, { method: 'DELETE', token: memberToken }), 403);
  });
  await check('non-members cannot read or administer workspace resources', async () => {
    await expectError(request(`/workspaces/${workspace.id}/members`, { token: outsiderToken }), 403);
    await expectError(request(`/workspaces/${workspace.id}/analytics`, { token: outsiderToken }), 403);
    await expectError(request(`/workspaces/${workspace.id}/members`, { method: 'POST', token: outsiderToken, body: { email: testEmail('member') } }), 403);
  });
  await check('workspace owner cannot be removed', async () => {
    await expectError(request(`/workspaces/${workspace.id}/members/${adminReg.data.user.id}`, { method: 'DELETE', token: adminToken }), 400);
    await expectError(request(`/workspaces/${workspace.id}/members/${adminReg.data.user.id}`, { method: 'PATCH', token: adminToken, body: { role: 'MEMBER' } }), 400);
  });

  const adminSocket = await connectSocket(adminToken);
  const outsiderSocket = await connectSocket(outsiderToken);
  adminSocket.emit('workspace:join', workspace.id);
  outsiderSocket.emit('workspace:join', workspace.id);
  await sleep(150);
  await check('Socket.io authenticates users and only emits events to authorized workspace members', async () => {
    const adminEvent = nextEvent(adminSocket, 'task_created');
    let outsiderReceived = false;
    outsiderSocket.on('task_created', () => { outsiderReceived = true; });
    const created = await request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Board task', description: 'Smoke-test description', status: 'Pending', priority: 'High', assigneeId: memberReg.data.user.id, dueDate: new Date(Date.now() + 86400000).toISOString() } });
    assertStatus(created, 201);
    const emitted = await adminEvent;
    assert.equal(emitted.id, created.data.id);
    await sleep(250); assert.equal(outsiderReceived, false);
    globalThis.firstTask = created.data;
  });
  const overdueResult = await request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Overdue task', status: 'Pending', priority: 'Low', assigneeId: memberReg.data.user.id, dueDate: new Date(Date.now() - 86400000).toISOString() } });
  assertStatus(overdueResult, 201);
  const doneResult = await request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Already completed', status: 'Done', priority: 'Medium', assigneeId: adminReg.data.user.id, dueDate: new Date(Date.now() - 86400000).toISOString() } });
  assertStatus(doneResult, 201);
  const peerResult = await request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Position peer', status: 'Processing', priority: 'Low', assigneeId: memberReg.data.user.id } });
  assertStatus(peerResult, 201);
  globalThis.overdueTask = overdueResult.data; globalThis.doneTask = doneResult.data; globalThis.peerTask = peerResult.data;

  await check('task search returns matching tasks with workspace mapping and respects membership access', async () => {
    const found = await request('/tasks/search?q=Board%20task', { token: memberToken });
    assertStatus(found, 200);
    assert.ok(found.data.some(task => task.id === firstTask.id && task.workspace.id === workspace.id && task.workspace.name === workspace.name));
    const hidden = await request('/tasks/search?q=Board%20task', { token: outsiderToken });
    assertStatus(hidden, 200); assert.equal(hidden.data.length, 0);
  });

  await check('task list preserves status, priority, assignment, and ordering', async () => {
    const list = await request(`/workspaces/${workspace.id}/tasks`, { token: memberToken });
    assertStatus(list, 200); assert.equal(list.data.length, 4);
    assert.ok(list.data.some(t => t.id === firstTask.id && t.status === 'Pending' && t.priority === 'High' && t.assignee.id === memberReg.data.user.id));
    assert.ok(list.data.some(t => t.id === doneTask.id && t.status === 'Done'));
  });
  await check('task creation rejects invalid enums and unauthorized workspace IDs', async () => {
    await expectError(request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Bad status', status: 'Backlog' } }), 400);
    await expectError(request('/tasks', { method: 'POST', token: adminToken, body: { workspaceId: workspace.id, title: 'Bad priority', priority: 'Urgent' } }), 400);
    await expectError(request('/tasks', { method: 'POST', token: outsiderToken, body: { workspaceId: workspace.id, title: 'Unauthorized' } }), 403);
  });
  await check('task updates persist status/order, reject invalid values, and emit events', async () => {
    const updateEvent = nextEvent(adminSocket, 'task_updated');
    const updated = await request(`/tasks/${firstTask.id}`, { method: 'PUT', token: memberToken, body: { status: 'Processing', order: 0 } });
    assertStatus(updated, 200); assert.equal(updated.data.status, 'Processing'); assert.equal(updated.data.position, 0);
    assert.equal((await updateEvent).status, 'Processing');
    let rows = await request(`/workspaces/${workspace.id}/tasks`, { token: adminToken });
    let processing = rows.data.filter(task => task.status === 'Processing').sort((a, b) => a.position - b.position);
    assert.deepEqual(processing.map(task => task.id), [firstTask.id, peerTask.id]);
    assert.deepEqual(processing.map(task => task.position), [0, 1]);
    const reordered = await request(`/tasks/${peerTask.id}`, { method: 'PUT', token: memberToken, body: { status: 'Processing', order: 0 } });
    assertStatus(reordered, 200); assert.equal(reordered.data.position, 0);
    rows = await request(`/workspaces/${workspace.id}/tasks`, { token: adminToken });
    processing = rows.data.filter(task => task.status === 'Processing').sort((a, b) => a.position - b.position);
    assert.deepEqual(processing.map(task => task.id), [peerTask.id, firstTask.id]);
    assert.deepEqual(processing.map(task => task.position), [0, 1]);
    await expectError(request(`/tasks/${firstTask.id}`, { method: 'PUT', token: adminToken, body: { status: 'Backlog' } }), 400);
    await expectError(request(`/tasks/${firstTask.id}`, { method: 'PUT', token: adminToken, body: { priority: 'Critical' } }), 400);
    await expectError(request(`/tasks/${firstTask.id}`, { method: 'PUT', token: outsiderToken, body: { title: 'No access' } }), 403);
  });
  await check('assignees must belong to the workspace', async () => {
    await expectError(request(`/tasks/${firstTask.id}`, { method: 'PUT', token: adminToken, body: { assigneeId: outsiderReg.data.user.id } }), 400);
  });
  await check('subtasks can be created and marked complete', async () => {
    const created = await request(`/tasks/${firstTask.id}/subtasks`, { method: 'POST', token: memberToken, body: { title: 'Checklist item' } });
    assertStatus(created, 201);
    const updated = await request(`/subtasks/${created.data.id}`, { method: 'PATCH', token: memberToken, body: { isCompleted: true } });
    assertStatus(updated, 200); assert.equal(updated.data.isCompleted, true);
    const task = await request(`/workspaces/${workspace.id}/tasks`, { token: adminToken });
    assert.equal(task.data.find(t => t.id === firstTask.id).subtasks[0].isCompleted, true);
  });
  await check('comments save the author and timestamp', async () => {
    const comment = await request(`/tasks/${firstTask.id}/comments`, { method: 'POST', token: memberToken, body: { content: 'Smoke-test comment' } });
    assertStatus(comment, 201); assert.equal(comment.data.user.id, memberReg.data.user.id); assert.ok(comment.data.createdAt);
    const task = await request(`/workspaces/${workspace.id}/tasks`, { token: adminToken });
    assert.equal(task.data.find(t => t.id === firstTask.id).comments[0].content, 'Smoke-test comment');
  });
  await check('analytics totals, completion trend, assignees, and overdue handling are accurate', async () => {
    const analytics = await request(`/workspaces/${workspace.id}/analytics`, { token: adminToken });
    assertStatus(analytics, 200); assert.equal(analytics.data.total, 4);
    assert.deepEqual(analytics.data.counts, { Pending: 1, Processing: 2, Done: 1 });
    assert.equal(analytics.data.completion, 25); assert.equal(analytics.data.overdue, 1);
    assert.ok(analytics.data.completedOverTime.some(row => row.count >= 1));
    assert.ok(analytics.data.byAssignee.some(row => row.name === 'Smoke Member' && row.count === 3));
  });
  await check('task deletion removes the task and emits task_deleted', async () => {
    const deletedEvent = nextEvent(adminSocket, 'task_deleted');
    assertStatus(await request(`/tasks/${overdueTask.id}`, { method: 'DELETE', token: adminToken }), 204);
    const payload = await deletedEvent;
    assert.equal(payload.id, overdueTask.id); assert.equal(payload.workspaceId, workspace.id);
    assert.equal(payload.title, 'Overdue task');
    const peerDeletedEvent = nextEvent(adminSocket, 'task_deleted');
    assertStatus(await request(`/tasks/${peerTask.id}`, { method: 'DELETE', token: adminToken }), 204);
    assert.equal((await peerDeletedEvent).id, peerTask.id);
    const list = await request(`/workspaces/${workspace.id}/tasks`, { token: adminToken });
    assert.ok(!list.data.some(t => [overdueTask.id, peerTask.id].includes(t.id)));
    assert.equal(list.data.find(t => t.id === firstTask.id).position, 0);
  });
  await check('member removal takes effect for subsequent API access', async () => {
    assertStatus(await request(`/workspaces/${workspace.id}/members/${memberReg.data.user.id}`, { method: 'DELETE', token: adminToken }), 204);
    await expectError(request(`/workspaces/${workspace.id}/tasks`, { token: memberToken }), 403);
  });
  await check('only an Admin or the workspace owner can delete; deletion emits an event and removes access', async () => {
    await expectError(request(`/workspaces/${workspace.id}`, { method: 'DELETE', token: outsiderToken }), 403);
    await prisma.workspaceMember.update({ where: { workspaceId_userId: { workspaceId: workspace.id, userId: adminReg.data.user.id } }, data: { role: 'MEMBER' } });
    const deletedEvent = nextEvent(adminSocket, 'workspace_deleted');
    assertStatus(await request(`/workspaces/${workspace.id}`, { method: 'DELETE', token: adminToken }), 204);
    assert.deepEqual(await deletedEvent, { workspaceId: workspace.id });
    workspaces.splice(workspaces.indexOf(workspace.id), 1);
    await expectError(request(`/workspaces/${workspace.id}/tasks`, { token: adminToken }), 403);
  });
  await check('socket rejects an invalid JWT', async () => {
    await assert.rejects(connectSocket('invalid-token'));
  });
} catch (error) {
  console.error(`FAIL  ${error.stack || error}`);
  process.exitCode = 1;
} finally {
  for (const socket of sockets) socket.disconnect();
  try {
    if (workspaces.length) await prisma.workspace.deleteMany({ where: { id: { in: workspaces } } });
    if (users.length) await prisma.user.deleteMany({ where: { id: { in: users } } });
    console.log(`CLEAN  Removed ${workspaces.length} temporary workspace(s) and ${users.length} temporary user(s).`);
  } catch (error) {
    console.error(`CLEANUP FAILED: ${error.message}`);
    process.exitCode = 1;
  }
  await prisma.$disconnect();
  console.log(`RESULT ${checks.length} checks completed.`);
}
