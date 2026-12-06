# Kanban Board

A responsive team task manager built from the supplied project guide. It includes JWT authentication, Admin/Member workspace roles, a three-column board, ordered drag-and-drop, task details with checklists and comments, workspace sockets, and an analytics view.

## Requirements

- Node.js 20 or newer
- PostgreSQL 14 or newer
- npm 10 or newer

## Start locally

1. Create a PostgreSQL database named `kanban` (or change `DATABASE_URL`).
2. Copy `.env.example` to `server/.env` and set a strong `JWT_SECRET` and your PostgreSQL URL.
3. From the repository root, run `npm install`.
4. Run `npm run db:generate` and `npm run db:migrate`.
5. Run `npm run dev`; open <http://localhost:5173>.

The API runs at `http://localhost:4000`. For a second-user collaboration check, register another account and add it to a workspace from the Team panel using their email address.

## Scripts

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start Vite and the Express/Socket.io API |
| `npm run build` | Build the React client |
| `npm run test:smoke` | Run API, authorization, persistence, ordering, analytics, and Socket.io checks |
| `npm run db:generate` | Generate the Prisma client |
| `npm run db:migrate` | Apply the initial PostgreSQL migration |
| `npm run db:studio` | Open Prisma Studio |

The smoke checks require the API and PostgreSQL to be running. They create uniquely named temporary users and a workspace, then remove those records when finished. Run them only against a local development database, not production.

## Security and behavior

- Passwords are stored as bcrypt hashes; the API returns signed JWTs and safe user fields only.
- Every workspace route checks membership. Only Admins can add/remove members or change roles; the workspace owner cannot be demoted or removed.
- A user with no workspace membership can create their first workspace and becomes its Admin. Members cannot create additional workspaces; an account that is Admin in any workspace can create another.
- Only workspace Admins or the workspace owner can delete a workspace. The app requires typing its exact name, then deletes that workspace and its tasks, checklists, comments, and memberships. User accounts remain.
- Socket connections authenticate with the same JWT and are admitted to a workspace room only after membership verification.
- Task status and order changes are persisted in a database transaction before socket events are emitted.
- Dates are stored as UTC timestamps. Analytics excludes completed tasks from overdue counts.
- Task descriptions are rendered as plain text, avoiding unsafe HTML injection.

## Main routes

`POST /api/auth/register`, `POST /api/auth/login`, `GET/POST /api/workspaces`, `DELETE /api/workspaces/:id` (Admin only), `GET /api/workspaces/:id/tasks`, `POST /api/tasks`, `PUT/DELETE /api/tasks/:id`, `POST /api/tasks/:id/subtasks`, `PATCH /api/subtasks/:id`, `POST /api/tasks/:id/comments`, and `GET /api/workspaces/:id/analytics`.
