import { jest } from "@jest/globals";

const mockUpload = jest.fn();
const mockDownload = jest.fn();
const mockRemove = jest.fn();
const mockGetPublicUrl = jest.fn();
const mockCreateSignedUrl = jest.fn();

const mockFrom = jest.fn(() => ({
  upload: mockUpload,
  download: mockDownload,
  remove: mockRemove,
  getPublicUrl: mockGetPublicUrl,
  createSignedUrl: mockCreateSignedUrl,
}));

const mockCreateClient = jest.fn(() => ({
  storage: {
    from: mockFrom,
  },
}));

jest.unstable_mockModule("@supabase/supabase-js", () => ({
  createClient: mockCreateClient,
}));

const {
  uploadPrivateObject,
  downloadPrivateObject,
  deletePrivateObject,
} = await import("../src/services/storageService.js");

describe("storageService with mocked Supabase SDK", () => {
  const prevEnv = {};

  beforeEach(() => {
    prevEnv.SUPABASE_URL = process.env.SUPABASE_URL;
    prevEnv.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
    prevEnv.SUPABASE_BUCKET = process.env.SUPABASE_BUCKET;

    process.env.SUPABASE_URL = "https://mock-project.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "mock-service-role-key-for-unit-test";
    process.env.SUPABASE_BUCKET = "trustvault-documents";

    jest.clearAllMocks();
  });

  afterEach(() => {
    for (const key of [
      "SUPABASE_URL",
      "SUPABASE_SERVICE_ROLE_KEY",
      "SUPABASE_BUCKET",
    ]) {
      if (prevEnv[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = prevEnv[key];
      }
    }
  });

  test("uploads an object privately to the configured bucket without generating public/signed URLs", async () => {
    mockUpload.mockResolvedValueOnce({ data: { path: "documents/u1/id.pdf" }, error: null });
    const buffer = Buffer.from("%PDF-1.7\n", "ascii");

    await expect(
      uploadPrivateObject({
        storagePath: "documents/u1/id.pdf",
        buffer,
        contentType: "application/pdf",
      })
    ).resolves.toBeUndefined();

    expect(mockFrom).toHaveBeenCalledWith("trustvault-documents");
    expect(mockUpload).toHaveBeenCalledWith("documents/u1/id.pdf", buffer, {
      contentType: "application/pdf",
      upsert: false,
    });
    expect(mockGetPublicUrl).not.toHaveBeenCalled();
    expect(mockCreateSignedUrl).not.toHaveBeenCalled();
  });

  test("sanitizes Supabase upload errors and never leaks raw SDK messages", async () => {
    mockUpload.mockResolvedValueOnce({
      data: null,
      error: { message: "Forbidden: key=mock-service-role-key-for-unit-test" },
    });

    let caught;
    try {
      await uploadPrivateObject({
        storagePath: "documents/u1/id.pdf",
        buffer: Buffer.from("%PDF-1.7\n"),
        contentType: "application/pdf",
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toBe("Storage upload failed");
    expect(caught.message).not.toContain("mock-service-role-key");
  });

  test("downloads an object from the private bucket and returns a Buffer", async () => {
    const expected = Buffer.from("Hello private bucket", "utf8");
    mockDownload.mockResolvedValueOnce({
      data: {
        arrayBuffer: async () =>
          expected.buffer.slice(
            expected.byteOffset,
            expected.byteOffset + expected.byteLength
          ),
      },
      error: null,
    });

    const result = await downloadPrivateObject("documents/u1/id.txt");

    expect(mockFrom).toHaveBeenCalledWith("trustvault-documents");
    expect(mockDownload).toHaveBeenCalledWith("documents/u1/id.txt");
    expect(Buffer.isBuffer(result)).toBe(true);
    expect(result).toEqual(expected);
  });

  test("sanitizes Supabase download errors and missing data", async () => {
    mockDownload.mockResolvedValueOnce({
      data: null,
      error: { message: "https://mock-project.supabase.co/storage internal error" },
    });

    let caught;
    try {
      await downloadPrivateObject("documents/u1/missing.txt");
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toBe("Storage download failed");
    expect(caught.message).not.toContain("mock-project.supabase.co");
  });

  test("deletes an object from the private bucket for cleanup", async () => {
    mockRemove.mockResolvedValueOnce({ data: [{ name: "documents/u1/id.pdf" }], error: null });

    await expect(
      deletePrivateObject("documents/u1/id.pdf")
    ).resolves.toBeUndefined();

    expect(mockFrom).toHaveBeenCalledWith("trustvault-documents");
    expect(mockRemove).toHaveBeenCalledWith(["documents/u1/id.pdf"]);
  });

  test("sanitizes Supabase object deletion errors", async () => {
    mockRemove.mockResolvedValueOnce({
      data: null,
      error: { message: "Internal bucket policy secret detail" },
    });

    let caught;
    try {
      await deletePrivateObject("documents/u1/id.pdf");
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toBe("Storage cleanup failed");
    expect(caught.message).not.toContain("policy secret");
  });
});
