import { mkdir, writeFile } from "fs/promises";
import path from "path";
import { randomUUID } from "crypto";
import { put } from "@vercel/blob";

export interface UploadAdapter {
  save(file: File): Promise<string>;
}

const UPLOAD_DIR = path.join(process.cwd(), "public", "uploads");

function randomFilename(file: File) {
  // Only keep a short alphanumeric extension from the client-supplied name —
  // it can contain path separators (e.g. "a.jpg/../../../etc/passwd"), which
  // would otherwise let path.join() escape UPLOAD_DIR and write anywhere on
  // disk the process has access to.
  const rawExt = file.name.split(".").pop() || "";
  const ext = /^[a-zA-Z0-9]{1,5}$/.test(rawExt) ? rawExt : "jpg";
  return `${randomUUID()}.${ext}`;
}

/**
 * Local-disk adapter for dev without Blob storage configured. Files written
 * here don't survive a redeploy/serverless cold start, so this is not safe
 * for production — see VercelBlobUploadAdapter below.
 */
class LocalUploadAdapter implements UploadAdapter {
  async save(file: File): Promise<string> {
    await mkdir(UPLOAD_DIR, { recursive: true });
    const filename = randomFilename(file);
    const buffer = Buffer.from(await file.arrayBuffer());
    await writeFile(path.join(UPLOAD_DIR, filename), buffer);
    return `/uploads/${filename}`;
  }
}

/**
 * Object-storage adapter backed by Vercel Blob. Used automatically once the
 * project's Blob store is connected (Vercel injects BLOB_READ_WRITE_TOKEN),
 * so uploads survive redeploys instead of writing to ephemeral disk.
 */
class VercelBlobUploadAdapter implements UploadAdapter {
  async save(file: File): Promise<string> {
    const { url } = await put(`uploads/${randomFilename(file)}`, file, {
      access: "public",
      contentType: file.type,
    });
    return url;
  }
}

const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const LOCAL_UPLOAD_PATH = new RegExp(`^/uploads/${UUID}\\.[a-zA-Z0-9]{1,5}$`);
const BLOB_HOST_SUFFIX = ".public.blob.vercel-storage.com";

/**
 * True only for URLs our own upload route could have produced:
 * `/uploads/<uuid>.<ext>` on local disk, or — when Vercel Blob is configured —
 * `https://<store>.public.blob.vercel-storage.com/uploads/<uuid>.<ext>`.
 * Anything else (other hosts, data: URLs, path tricks) is rejected, so a
 * crafted form can't attach arbitrary images to an authentication record.
 */
export function isOwnUploadUrl(url: string): boolean {
  if (LOCAL_UPLOAD_PATH.test(url)) return !process.env.BLOB_READ_WRITE_TOKEN;
  if (!process.env.BLOB_READ_WRITE_TOKEN) return false;

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return (
    parsed.protocol === "https:" &&
    parsed.hostname.endsWith(BLOB_HOST_SUFFIX) &&
    parsed.hostname.length > BLOB_HOST_SUFFIX.length &&
    !parsed.port &&
    !parsed.username &&
    !parsed.password &&
    !parsed.search &&
    !parsed.hash &&
    LOCAL_UPLOAD_PATH.test(parsed.pathname)
  );
}

export const uploadAdapter: UploadAdapter = process.env.BLOB_READ_WRITE_TOKEN
  ? new VercelBlobUploadAdapter()
  : new LocalUploadAdapter();
