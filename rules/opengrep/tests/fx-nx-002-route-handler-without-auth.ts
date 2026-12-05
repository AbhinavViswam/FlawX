// app/api/posts/route.ts (App Router route handlers)
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY as string);

// ruleid: fx-nx-002-route-handler-without-auth
export async function POST(request: Request) {
  const body = await request.json();
  const post = await prisma.post.create({ data: { title: body.title } });
  return NextResponse.json(post);
}

// ruleid: fx-nx-002-route-handler-without-auth
export async function DELETE(request: Request) {
  const id = new URL(request.url).searchParams.get("id") ?? "";
  await prisma.post.delete({ where: { id } });
  return new Response(null, { status: 204 });
}

// ok: fx-nx-002-route-handler-without-auth
export async function PUT(request: Request) {
  const session = await auth();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const body = await request.json();
  return NextResponse.json(await prisma.post.update({ where: { id: body.id }, data: { title: body.title } }));
}

// ok: fx-nx-002-route-handler-without-auth
export async function PATCH(request: Request) {
  const sig = request.headers.get("stripe-signature") ?? "";
  const event = stripe.webhooks.constructEvent(await request.text(), sig, process.env.STRIPE_WEBHOOK_SECRET as string);
  return NextResponse.json({ received: event.id });
}

// ok: fx-nx-002-route-handler-without-auth
export async function GET() {
  return NextResponse.json(await prisma.post.findMany());
}

// pages/api/comments.ts (Pages Router API route)
// ruleid: fx-nx-002-route-handler-without-auth
export default async function handler(req: any, res: any) {
  if (req.method === "POST") {
    const comment = await prisma.comment.create({ data: { body: req.body.text } });
    return res.status(201).json(comment);
  }
  res.status(405).end();
}

// pages/api/profile.ts (a second file's default export, kept here so there is one test file per rule)
// ok: fx-nx-002-route-handler-without-auth
export default async function profileHandler(req: any, res: any) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  await prisma.user.update({ where: { id: session.user.id }, data: { name: req.body.name } });
  res.status(204).end();
}

// pages/api/health.ts
// ok: fx-nx-002-route-handler-without-auth
export default function health(req: any, res: any) {
  res.status(200).json({ ok: true });
}

declare const getServerSession: any;
declare const authOptions: any;
