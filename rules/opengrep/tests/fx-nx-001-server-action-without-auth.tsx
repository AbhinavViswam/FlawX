"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { currentUser } from "@clerk/nextjs/server";
import { prisma } from "@/lib/prisma";
import { db } from "@/db";
import { posts } from "@/db/schema";

// ruleid: fx-nx-001-server-action-without-auth
export async function deletePost(id: string) {
  await prisma.post.delete({ where: { id } });
  revalidatePath("/posts");
}

// ruleid: fx-nx-001-server-action-without-auth
export async function createPost(formData: FormData) {
  const title = String(formData.get("title"));
  await db.insert(posts).values({ title });
}

// ruleid: fx-nx-001-server-action-without-auth
export const updateEmail = async (userId: string, email: string) => {
  await prisma.user.update({ where: { id: userId }, data: { email } });
};

// ruleid: fx-nx-001-server-action-without-auth
export async function notifyBilling(amount: number) {
  await fetch("https://billing.internal/charge", { method: "POST", body: JSON.stringify({ amount }) });
}

// ok: fx-nx-001-server-action-without-auth
export async function deletePostSafely(id: string) {
  const session = await auth();
  if (!session?.user) throw new Error("Unauthorized");
  await prisma.post.delete({ where: { id, authorId: session.user.id } });
}

// ok: fx-nx-001-server-action-without-auth
export async function renamePost(id: string, title: string) {
  const user = await getCurrentUser();
  if (!user) return;
  await prisma.post.update({ where: { id, authorId: user.id }, data: { title } });
}

// ok: fx-nx-001-server-action-without-auth
export async function listPosts() {
  return prisma.post.findMany({ take: 10 });
}

async function getCurrentUser() {
  return null;
}


export default function CommentsPage() {
  // ruleid: fx-nx-001-server-action-without-auth
  async function addComment(formData: FormData) {
    "use server";
    await prisma.comment.create({ data: { body: String(formData.get("body")) } });
  }

  // ok: fx-nx-001-server-action-without-auth
  async function addCommentSafe(formData: FormData) {
    "use server";
    const user = await currentUser();
    if (!user) throw new Error("Unauthorized");
    await prisma.comment.create({ data: { body: String(formData.get("body")), userId: user.id } });
  }

  // ok: fx-nx-001-server-action-without-auth
  async function notAnAction() {
    await prisma.comment.create({ data: { body: "x" } });
  }

  return <form action={addComment} />;
}
