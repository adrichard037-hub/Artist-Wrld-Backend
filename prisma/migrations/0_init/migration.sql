-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "backupsnapshot_ownerRole" AS ENUM ('ADMIN', 'ARTIST', 'BUYER', 'DELIVERY_MAN');

-- CreateEnum
CREATE TYPE "deleteduseraudit_role" AS ENUM ('ADMIN', 'ARTIST', 'BUYER', 'DELIVERY_MAN');

-- CreateEnum
CREATE TYPE "user_role" AS ENUM ('ADMIN', 'ARTIST', 'BUYER', 'DELIVERY_MAN');

-- CreateTable
CREATE TABLE "artistprofile" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "bio" TEXT,
    "location" TEXT,
    "profileImage" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "artistprofile_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "artwork" (
    "id" TEXT NOT NULL,
    "artistId" TEXT NOT NULL,
    "title" VARCHAR(150) NOT NULL,
    "category" VARCHAR(80) NOT NULL,
    "description" TEXT,
    "price" DECIMAL(12,2) NOT NULL,
    "image" TEXT,
    "status" VARCHAR(30) NOT NULL DEFAULT 'Draft',
    "views" INTEGER NOT NULL DEFAULT 0,
    "sales" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "artwork_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "auditlog" (
    "id" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "details" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "auditlog_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "backupsnapshot" (
    "id" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "ownerRole" "backupsnapshot_ownerRole" NOT NULL,
    "format" VARCHAR(100) NOT NULL,
    "payload" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "backupsnapshot_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "buyerprofile" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "location" TEXT,
    "profileImage" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "buyerprofile_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "buyerwishlistitem" (
    "id" TEXT NOT NULL,
    "buyerId" TEXT NOT NULL,
    "artworkId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "buyerwishlistitem_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "configurationsetting" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "configurationsetting_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "dashboardpreference" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "key" VARCHAR(100) NOT NULL,
    "value" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "dashboardpreference_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "deleteduseraudit" (
    "id" TEXT NOT NULL,
    "originalUserId" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "role" "deleteduseraudit_role" NOT NULL,
    "deletedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deletedBy" TEXT,
    "reason" TEXT,

    CONSTRAINT "deleteduseraudit_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "deliveryassignment" (
    "id" TEXT NOT NULL,
    "deliveryManId" TEXT NOT NULL,
    "orderReference" TEXT,
    "artworkTitle" VARCHAR(150) NOT NULL,
    "customerName" VARCHAR(150) NOT NULL,
    "pickup" VARCHAR(255) NOT NULL,
    "destination" VARCHAR(255) NOT NULL,
    "scheduledDate" TIMESTAMP(3),
    "status" VARCHAR(30) NOT NULL DEFAULT 'Assigned',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "deliveryassignment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "deliveryprofile" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "phone" TEXT,
    "serviceArea" TEXT,
    "avatar" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "deliveryprofile_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "loginchallenge" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "rememberMe" BOOLEAN NOT NULL DEFAULT false,
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "loginchallenge_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "message" (
    "id" TEXT NOT NULL,
    "senderId" TEXT NOT NULL,
    "recipientId" TEXT NOT NULL,
    "subject" VARCHAR(200) NOT NULL,
    "body" TEXT NOT NULL,
    "readAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "message_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "order" (
    "id" TEXT NOT NULL,
    "buyerId" TEXT NOT NULL,
    "artistId" TEXT NOT NULL,
    "artworkId" TEXT NOT NULL,
    "artworkTitle" VARCHAR(150) NOT NULL,
    "quantity" INTEGER NOT NULL DEFAULT 1,
    "unitPrice" DECIMAL(12,2) NOT NULL,
    "total" DECIMAL(12,2) NOT NULL,
    "status" VARCHAR(30) NOT NULL DEFAULT 'PENDING',
    "shippingAddress" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "order_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "session" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "session_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "user" (
    "id" TEXT NOT NULL,
    "fullName" TEXT NOT NULL,
    "username" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "passwordSalt" TEXT NOT NULL,
    "role" "user_role" NOT NULL DEFAULT 'BUYER',
    "isActive" BOOLEAN NOT NULL DEFAULT true,
    "twoFactorEnabled" BOOLEAN NOT NULL DEFAULT false,
    "twoFactorSecret" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "twoFactorPendingSecret" TEXT,
    "registrationComplete" BOOLEAN NOT NULL DEFAULT false,
    "registrationEnrollmentAttempts" INTEGER NOT NULL DEFAULT 0,
    "registrationEnrollmentExpiresAt" TIMESTAMP(3),
    "registrationEnrollmentTokenHash" TEXT,
    "artistApprovalStatus" TEXT NOT NULL DEFAULT 'PENDING',

    CONSTRAINT "user_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ArtistProfile_userId_key" ON "artistprofile"("userId");

-- CreateIndex
CREATE INDEX "ArtistProfile_userId_idx" ON "artistprofile"("userId");

-- CreateIndex
CREATE INDEX "Artwork_artistId_idx" ON "artwork"("artistId");

-- CreateIndex
CREATE INDEX "Artwork_status_idx" ON "artwork"("status");

-- CreateIndex
CREATE INDEX "BackupSnapshot_ownerId_createdAt_idx" ON "backupsnapshot"("ownerId", "createdAt");

-- CreateIndex
CREATE INDEX "BackupSnapshot_ownerRole_createdAt_idx" ON "backupsnapshot"("ownerRole", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "BuyerProfile_userId_key" ON "buyerprofile"("userId");

-- CreateIndex
CREATE INDEX "BuyerProfile_userId_idx" ON "buyerprofile"("userId");

-- CreateIndex
CREATE INDEX "BuyerWishlistItem_artworkId_idx" ON "buyerwishlistitem"("artworkId");

-- CreateIndex
CREATE INDEX "BuyerWishlistItem_buyerId_idx" ON "buyerwishlistitem"("buyerId");

-- CreateIndex
CREATE UNIQUE INDEX "BuyerWishlistItem_buyerId_artworkId_key" ON "buyerwishlistitem"("buyerId", "artworkId");

-- CreateIndex
CREATE UNIQUE INDEX "ConfigurationSetting_key_key" ON "configurationsetting"("key");

-- CreateIndex
CREATE INDEX "DashboardPreference_userId_idx" ON "dashboardpreference"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "DashboardPreference_userId_key_key" ON "dashboardpreference"("userId", "key");

-- CreateIndex
CREATE INDEX "DeliveryAssignment_deliveryManId_idx" ON "deliveryassignment"("deliveryManId");

-- CreateIndex
CREATE INDEX "DeliveryAssignment_orderReference_idx" ON "deliveryassignment"("orderReference");

-- CreateIndex
CREATE INDEX "DeliveryAssignment_status_idx" ON "deliveryassignment"("status");

-- CreateIndex
CREATE UNIQUE INDEX "DeliveryProfile_userId_key" ON "deliveryprofile"("userId");

-- CreateIndex
CREATE INDEX "DeliveryProfile_userId_idx" ON "deliveryprofile"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "LoginChallenge_tokenHash_key" ON "loginchallenge"("tokenHash");

-- CreateIndex
CREATE INDEX "LoginChallenge_expiresAt_idx" ON "loginchallenge"("expiresAt");

-- CreateIndex
CREATE INDEX "LoginChallenge_userId_idx" ON "loginchallenge"("userId");

-- CreateIndex
CREATE INDEX "Message_readAt_idx" ON "message"("readAt");

-- CreateIndex
CREATE INDEX "Message_recipientId_createdAt_idx" ON "message"("recipientId", "createdAt");

-- CreateIndex
CREATE INDEX "Message_senderId_createdAt_idx" ON "message"("senderId", "createdAt");

-- CreateIndex
CREATE INDEX "Order_artistId_idx" ON "order"("artistId");

-- CreateIndex
CREATE INDEX "Order_artworkId_idx" ON "order"("artworkId");

-- CreateIndex
CREATE INDEX "Order_buyerId_idx" ON "order"("buyerId");

-- CreateIndex
CREATE INDEX "Order_createdAt_idx" ON "order"("createdAt");

-- CreateIndex
CREATE INDEX "Order_status_idx" ON "order"("status");

-- CreateIndex
CREATE UNIQUE INDEX "Session_tokenHash_key" ON "session"("tokenHash");

-- CreateIndex
CREATE INDEX "Session_expiresAt_idx" ON "session"("expiresAt");

-- CreateIndex
CREATE INDEX "Session_userId_idx" ON "session"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "User_username_key" ON "user"("username");

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "user"("email");

-- CreateIndex
CREATE UNIQUE INDEX "User_registrationEnrollmentTokenHash_key" ON "user"("registrationEnrollmentTokenHash");

-- AddForeignKey
ALTER TABLE "buyerwishlistitem" ADD CONSTRAINT "BuyerWishlistItem_artworkId_fkey" FOREIGN KEY ("artworkId") REFERENCES "artwork"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "buyerwishlistitem" ADD CONSTRAINT "BuyerWishlistItem_buyerId_fkey" FOREIGN KEY ("buyerId") REFERENCES "user"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "loginchallenge" ADD CONSTRAINT "LoginChallenge_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE;
