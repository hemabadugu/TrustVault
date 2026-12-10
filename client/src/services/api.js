const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

// Stored strictly in memory — never in localStorage or sessionStorage
let csrfTokenMemory = null;
let unauthorizedHandler = null;

export class ApiError extends Error {
  constructor(message, { status = 0, code = null, errors = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.errors = errors;
  }
}

export const registerUnauthorizedHandler = (handler) => {
  unauthorizedHandler = handler;
};

export const setCsrfToken = (token) => {
  csrfTokenMemory = typeof token === "string" && token.length > 0 ? token : null;
};

export const clearCsrfToken = () => {
  csrfTokenMemory = null;
};

/**
 * Fetches a fresh CSRF token from GET /api/auth/csrf-token and stores it
 * strictly in memory.
 */
export const refreshCsrfToken = async () => {
  let response;
  try {
    response = await fetch("/api/auth/csrf-token", {
      method: "GET",
      credentials: "include",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(
      "Network error: unable to reach the TrustVault backend.",
      { status: 0, code: "NETWORK_ERROR" }
    );
  }

  const payload = await response.json().catch(() => null);
  const token = payload?.data?.csrfToken;

  if (!response.ok || typeof token !== "string" || token.length === 0) {
    throw new ApiError(
      payload?.message || "Failed to retrieve CSRF security token.",
      { status: response.status }
    );
  }

  setCsrfToken(token);
  return token;
};

const getOrFetchCsrfToken = async () => {
  if (csrfTokenMemory) {
    return csrfTokenMemory;
  }
  return refreshCsrfToken();
};

const formatStatusFallbackMessage = (status) => {
  switch (status) {
    case 401:
      return "Your session has expired or you are not logged in.";
    case 403:
      return "Access denied: you do not have permission for this action.";
    case 404:
      return "The requested resource was not found.";
    case 413:
      return "Payload or file exceeds the maximum allowed size (10 MB).";
    case 429:
      return "Too many requests. Please wait a moment and try again.";
    default:
      return "An unexpected server error occurred.";
  }
};

const parseResponsePayload = async (response) => {
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return response.json().catch(() => null);
  }
  return null;
};

/**
 * Centralized Fetch wrapper enforcing credentials: "include" and CSRF header
 * handling for all state-changing API requests.
 */
const apiRequest = async (
  path,
  {
    method = "GET",
    body = undefined,
    isMultipart = false,
    notifyUnauthorized = true,
    retryOnCsrfFailure = true,
  } = {}
) => {
  const upperMethod = method.toUpperCase();
  const headers = {};

  if (STATE_CHANGING_METHODS.has(upperMethod)) {
    const token = await getOrFetchCsrfToken();
    headers["x-csrf-token"] = token;
  }

  let requestBody = body;
  if (body !== undefined && !isMultipart) {
    headers["Content-Type"] = "application/json";
    requestBody = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(path, {
      method: upperMethod,
      credentials: "include",
      headers,
      body: requestBody,
    });
  } catch {
    throw new ApiError(
      "Network error: unable to connect to the server. Confirm the backend is running.",
      { status: 0, code: "NETWORK_ERROR" }
    );
  }

  const payload = await parseResponsePayload(response);

  // If CSRF token expired/rotated on server, refresh once and retry safely
  if (
    response.status === 403 &&
    retryOnCsrfFailure &&
    STATE_CHANGING_METHODS.has(upperMethod) &&
    typeof payload?.message === "string" &&
    payload.message.toLowerCase().includes("csrf")
  ) {
    await refreshCsrfToken();
    return apiRequest(path, {
      method: upperMethod,
      body,
      isMultipart,
      notifyUnauthorized,
      retryOnCsrfFailure: false,
    });
  }

  if (response.status === 401 && notifyUnauthorized && unauthorizedHandler) {
    unauthorizedHandler();
  }

  if (!response.ok) {
    throw new ApiError(
      payload?.message || formatStatusFallbackMessage(response.status),
      {
        status: response.status,
        errors: payload?.errors || null,
      }
    );
  }

  return payload;
};

const extractFilenameFromDisposition = (headerValue, fallbackName) => {
  if (typeof headerValue !== "string") return fallbackName;

  const utf8Match = headerValue.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match && utf8Match[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim());
    } catch {
      // Fallback to basic filename below
    }
  }

  const asciiMatch = headerValue.match(/filename="([^"]+)"/i);
  if (asciiMatch && asciiMatch[1]) {
    return asciiMatch[1].trim();
  }

  return fallbackName;
};

/**
 * Fetches document bytes through authenticated backend endpoints only
 * (/api/documents/:id/view or /download). Never hits Supabase directly.
 */
export const fetchDocumentFile = async (
  documentId,
  mode = "view",
  fallbackFilename = "document"
) => {
  const endpoint =
    mode === "download"
      ? `/api/documents/${encodeURIComponent(documentId)}/download`
      : `/api/documents/${encodeURIComponent(documentId)}/view`;

  let response;
  try {
    response = await fetch(endpoint, {
      method: "GET",
      credentials: "include",
    });
  } catch {
    throw new ApiError(
      "Network error while retrieving document from backend.",
      { status: 0, code: "NETWORK_ERROR" }
    );
  }

  if (!response.ok) {
    if (response.status === 401 && unauthorizedHandler) {
      unauthorizedHandler();
    }
    const payload = await parseResponsePayload(response);
    throw new ApiError(
      payload?.message || formatStatusFallbackMessage(response.status),
      { status: response.status }
    );
  }

  const blob = await response.blob();
  const contentType =
    response.headers.get("content-type") || blob.type || "application/octet-stream";
  const contentDisposition = response.headers.get("content-disposition") || "";
  const filename = extractFilenameFromDisposition(
    contentDisposition,
    fallbackFilename
  );
  const isAttachment = contentDisposition.toLowerCase().startsWith("attachment");

  return {
    blob,
    contentType,
    filename,
    isAttachment,
  };
};

export const triggerBlobDownload = (blob, filename) => {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = filename || "document";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
};

export const authApi = {
  getCsrfToken: refreshCsrfToken,

  register: ({ name, email, password }) =>
    apiRequest("/api/auth/register", {
      method: "POST",
      body: { name, email, password },
      notifyUnauthorized: false,
    }),

  login: async ({ email, password }) => {
    const res = await apiRequest("/api/auth/login", {
      method: "POST",
      body: { email, password },
      notifyUnauthorized: false,
    });

    // Backend rotates session + CSRF token on login; update in-memory CSRF token
    if (res?.data?.csrfToken) {
      setCsrfToken(res.data.csrfToken);
    } else {
      await refreshCsrfToken();
    }

    return res;
  },

  getCurrentUser: () =>
    apiRequest("/api/auth/me", {
      method: "GET",
      notifyUnauthorized: false,
    }),

  logout: async () => {
    const res = await apiRequest("/api/auth/logout", {
      method: "POST",
    });
    clearCsrfToken();
    return res;
  },
};

export const documentsApi = {
  listOwned: () => apiRequest("/api/documents", { method: "GET" }),

  listShared: () => apiRequest("/api/documents/shared", { method: "GET" }),

  upload: (file) => {
    const formData = new FormData();
    formData.append("file", file);
    return apiRequest("/api/documents/upload", {
      method: "POST",
      body: formData,
      isMultipart: true,
    });
  },

  viewFile: (documentId, fallbackFilename) =>
    fetchDocumentFile(documentId, "view", fallbackFilename),

  downloadFile: (documentId, fallbackFilename) =>
    fetchDocumentFile(documentId, "download", fallbackFilename),
};

export const sharesApi = {
  listForDocument: (documentId, { includeRevoked = true } = {}) => {
    const suffix = includeRevoked ? "?includeRevoked=true" : "";
    return apiRequest(
      `/api/documents/${encodeURIComponent(documentId)}/shares${suffix}`,
      {
        method: "GET",
      }
    );
  },

  create: (documentId, { email, permission }) =>
    apiRequest(`/api/documents/${encodeURIComponent(documentId)}/shares`, {
      method: "POST",
      body: { email, permission },
    }),

  updatePermission: (documentId, shareId, { permission }) =>
    apiRequest(
      `/api/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`,
      {
        method: "PATCH",
        body: { permission },
      }
    ),

  revoke: (documentId, shareId) =>
    apiRequest(
      `/api/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`,
      {
        method: "DELETE",
      }
    ),
};

export const auditApi = {
  list: ({ page = 1, limit = 20, action = "", documentId = "", actorUserId = "" } = {}) => {
    const params = new URLSearchParams();
    params.set("page", String(page));
    params.set("limit", String(limit));
    if (action) params.set("action", action);
    if (documentId) params.set("documentId", documentId.trim());
    if (actorUserId) params.set("actorUserId", actorUserId.trim());
    return apiRequest(`/api/audit?${params.toString()}`, { method: "GET" });
  },

  verifyChain: () => apiRequest("/api/audit/verify", { method: "GET" }),
};
