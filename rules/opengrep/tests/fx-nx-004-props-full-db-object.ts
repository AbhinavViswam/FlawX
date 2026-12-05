// pages/profile/[id].tsx
import type { GetServerSideProps } from "next";
import { prisma } from "@/lib/prisma";
import User from "@/models/User";

export async function getServerSideProps({ params }: any) {
  const user = await prisma.user.findUnique({ where: { id: params.id } });
  const safeUser = await prisma.user.findUnique({ where: { id: params.id }, select: { id: true, name: true } });
  if (params.mode === "full") {
    // ruleid: fx-nx-004-props-full-db-object
    return { props: { user } };
  }
  // ok: fx-nx-004-props-full-db-object
  return { props: { user: safeUser } };
}

export const getStaticProps: GetServerSideProps = async (ctx) => {
  const author = await User.findById(ctx.params?.id).lean();
  const posts = await prisma.post.findMany({ where: { published: true }, select: { id: true, title: true } });
  // ruleid: fx-nx-004-props-full-db-object
  return { props: { author: JSON.parse(JSON.stringify(author)), posts }, revalidate: 60 };
};

// pages/user/[id].tsx (another page, kept in the same test file)
export async function getServerSideProps({ params }: any) {
  const doc = await User.findById(params.id).select("name avatar");
  const name = doc ? doc.name : null;
  // ok: fx-nx-004-props-full-db-object
  return { props: { name } };
}
