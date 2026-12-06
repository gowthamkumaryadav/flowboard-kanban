ALTER TABLE "Workspace"
ADD COLUMN "inviteTokenHash" TEXT,
ADD COLUMN "inviteExpiresAt" TIMESTAMP(3);

CREATE UNIQUE INDEX "Workspace_inviteTokenHash_key" ON "Workspace"("inviteTokenHash");