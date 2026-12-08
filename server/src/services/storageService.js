import { getSupabaseBucket, getSupabaseClient } from "../config/supabase.js";

/**
 * Uploads a validated buffer to the private Supabase Storage bucket.
 * Never generates public URLs or exposes storage credentials.
 */
export const uploadPrivateObject = async ({
  storagePath,
  buffer,
  contentType,
}) => {
  const supabase = getSupabaseClient();
  const bucket = getSupabaseBucket();

  const { error } = await supabase.storage
    .from(bucket)
    .upload(storagePath, buffer, {
      contentType,
      upsert: false,
    });

  if (error) {
    throw new Error("Storage upload failed");
  }
};

/**
 * Downloads an object as a Buffer from the private Supabase Storage bucket.
 */
export const downloadPrivateObject = async (storagePath) => {
  const supabase = getSupabaseClient();
  const bucket = getSupabaseBucket();

  const { data, error } = await supabase.storage
    .from(bucket)
    .download(storagePath);

  if (error || !data) {
    throw new Error("Storage download failed");
  }

  const arrayBuffer = await data.arrayBuffer();
  return Buffer.from(arrayBuffer);
};

/**
 * Removes an object from the private Supabase Storage bucket.
 * Used as compensating cleanup if metadata persistence fails after upload.
 */
export const deletePrivateObject = async (storagePath) => {
  const supabase = getSupabaseClient();
  const bucket = getSupabaseBucket();

  const { error } = await supabase.storage.from(bucket).remove([storagePath]);

  if (error) {
    throw new Error("Storage cleanup failed");
  }
};

export const defaultStorageService = {
  uploadPrivateObject,
  downloadPrivateObject,
  deletePrivateObject,
};
