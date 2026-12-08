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
  logStorageError,
} = await import("../src/services/storageService.js");

describe("storageService with mocked Supabase SDK", () => {
  const prevEnv = {};
  let errorLogSpy;

  beforeEach(() => {
    prevEnv.SUPABASE_URL = process.env.SUPABASE_URL;
    prevEnv.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
    prevEnv.SUPABASE_BUCKET = process.env.SUPABASE_BUCKET;

    process.env.SUPABASE_URL = "https://mock-project.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "mock-service-role-key-for-unit-test";
    process.env.SUPABASE_BUCKET = "trustvault-documents";

    jest.clearAllMocks();
    errorLogSpy = jest.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    errorLogSpy.mockRestore();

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

  test("logs safe diagnostics on upload failure without leaking URLs, tokens, env values, or file contents", async () => {
    const secretFileContent = "CONFIDENTIAL_FILE_BODY_SHOULD_NOT_LOG";
    const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fakePayload.fakeSig";
    mockUpload.mockResolvedValueOnce({
      data: null,
      error: {
        name: "StorageApiError",
        status: 403,
        statusCode: "403",
        code: "Unauthorized",
        message: `Rejected at https://mock-project.supabase.co/storage with Bearer ${fakeJwt} key=mock-service-role-key-for-unit-test`,
      },
    });

    let caught;
    try {
      await uploadPrivateObject({
        storagePath: "documents/u1/id.pdf",
        buffer: Buffer.from(secretFileContent, "utf8"),
        contentType: "application/pdf",
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toBe("Storage upload failed");
    expect(caught.message).not.toContain("mock-service-role-key");

    expect(errorLogSpy).toHaveBeenCalledTimes(1);
    const loggedText = errorLogSpy.mock.calls[0].join(" ");
    expect(loggedText).toContain('"operation":"upload"');
    expect(loggedText).toContain('"status":403');
    expect(loggedText).toContain('"statusCode":"403"');
    expect(loggedText).toContain('"code":"Unauthorized"');
    expect(loggedText).not.toContain("mock-project.supabase.co");
    expect(loggedText).not.toContain("mock-service-role-key-for-unit-test");
    expect(loggedText).not.toContain(fakeJwt);
    expect(loggedText).not.toContain(secretFileContent);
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

  test("logs safe diagnostics on download failure and missing data without leaking secrets", async () => {
    mockDownload.mockResolvedValueOnce({
      data: null,
      error: {
        name: "StorageUnknownError",
        status: 500,
        statusCode: "500",
        message: "https://mock-project.supabase.co/storage failed sb_secret_1234567890abcdef",
        originalError: { cause: { code: "ECONNREFUSED" } },
      },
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

    expect(errorLogSpy).toHaveBeenCalledTimes(1);
    const loggedText = errorLogSpy.mock.calls[0].join(" ");
    expect(loggedText).toContain('"operation":"download"');
    expect(loggedText).toContain('"causeCode":"ECONNREFUSED"');
    expect(loggedText).not.toContain("mock-project.supabase.co");
    expect(loggedText).not.toContain("sb_secret_1234567890abcdef");
  });

  test("deletes an object from the private bucket for cleanup", async () => {
    mockRemove.mockResolvedValueOnce({ data: [{ name: "documents/u1/id.pdf" }], error: null });

    await expect(
      deletePrivateObject("documents/u1/id.pdf")
    ).resolves.toBeUndefined();

    expect(mockFrom).toHaveBeenCalledWith("trustvault-documents");
    expect(mockRemove).toHaveBeenCalledWith(["documents/u1/id.pdf"]);
  });

  test("logs safe diagnostics on cleanup deletion failure without leaking secrets", async () => {
    mockRemove.mockResolvedValueOnce({
      data: null,
      error: {
        name: "StorageApiError",
        status: 404,
        statusCode: "404",
        code: "NotFound",
        message: "Bucket not found; token=secret_token_value_123",
      },
    });

    let caught;
    try {
      await deletePrivateObject("documents/u1/id.pdf");
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toBe("Storage cleanup failed");
    expect(caught.message).not.toContain("secret_token_value_123");

    expect(errorLogSpy).toHaveBeenCalledTimes(1);
    const loggedText = errorLogSpy.mock.calls[0].join(" ");
    expect(loggedText).toContain('"operation":"cleanup"');
    expect(loggedText).toContain('"code":"NotFound"');
    expect(loggedText).not.toContain("secret_token_value_123");
  });

  test("logStorageError redacts arbitrary env values, URLs, tokens, and long strings", () => {
    const customEnv = {
      SUPABASE_URL: "https://custom-secret-ref.supabase.co",
      SUPABASE_SERVICE_ROLE_KEY: "custom_opaque_service_key_value",
      SESSION_SECRET: "super_secret_session_signing_value_12345",
    };

    logStorageError(
      "upload",
      {
        name: "StorageApiError",
        status: 401,
        statusCode: "401",
        code: "InvalidJWT",
        message:
          "Failed connecting to https://custom-secret-ref.supabase.co using custom_opaque_service_key_value and super_secret_session_signing_value_12345",
      },
      customEnv
    );

    const loggedText = errorLogSpy.mock.calls[0].join(" ");
    expect(loggedText).not.toContain("custom-secret-ref.supabase.co");
    expect(loggedText).not.toContain("custom_opaque_service_key_value");
    expect(loggedText).not.toContain("super_secret_session_signing_value_12345");
    expect(loggedText).toContain('"code":"InvalidJWT"');
  });
});
