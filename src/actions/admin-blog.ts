"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";
import { assertAdmin } from "@/lib/auth-guards";
import { slugify } from "@/lib/slugify";
import { mockProductImages } from "@/lib/mock-image";
import { BLOG_TAG, expireTags } from "@/lib/cache-tags";

export type BlogFormState = { error?: string; success?: boolean };

export async function createBlogPost(_prev: BlogFormState, formData: FormData): Promise<BlogFormState> {
  const admin = await assertAdmin();
  if (!admin) return { error: "Not authorized." };

  const title = String(formData.get("title") ?? "").trim();
  const excerpt = String(formData.get("excerpt") ?? "").trim();
  const content = String(formData.get("content") ?? "").trim();
  const publish = formData.get("publish") === "on";

  if (!title || !excerpt || !content) return { error: "Title, excerpt, and content are required." };

  await db.blogPost.create({
    data: {
      title,
      slug: slugify(`${title}-${Date.now()}`),
      excerpt,
      content,
      coverImage: mockProductImages(title, title, 1)[0],
      authorId: admin.id,
      publishedAt: publish ? new Date() : null,
    },
  });

  revalidatePath("/dashboard/admin/blog");
  expireTags(BLOG_TAG); // /blog and every post page
  return { success: true };
}

export async function updateBlogPost(
  id: string,
  data: { title?: string; excerpt?: string; content?: string; published?: boolean }
) {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  await db.blogPost.update({
    where: { id },
    data: {
      title: data.title,
      excerpt: data.excerpt,
      content: data.content,
      publishedAt: data.published === undefined ? undefined : data.published ? new Date() : null,
    },
  });

  revalidatePath("/dashboard/admin/blog");
  expireTags(BLOG_TAG); // /blog and every post page
  return { success: true };
}

export async function deleteBlogPost(id: string) {
  if (!(await assertAdmin())) return { error: "Not authorized." };
  await db.blogPost.delete({ where: { id } });
  revalidatePath("/dashboard/admin/blog");
  expireTags(BLOG_TAG); // /blog and every post page
  return { success: true };
}
