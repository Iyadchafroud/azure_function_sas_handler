import {
  app,
  HttpRequest,
  HttpResponseInit,
  InvocationContext,
} from "@azure/functions";
import {
  StorageSharedKeyCredential,
  generateBlobSASQueryParameters,
  SASProtocol,
  BlobSASPermissions,
} from "@azure/storage-blob";

function parseConnectionString(connectionString: string) {
  const parts = connectionString.split(";");
  const map: Record<string, string> = {};
  for (const p of parts) {
    const idx = p.indexOf("=");
    if (idx === -1) continue;
    const key = p.substring(0, idx);
    const val = p.substring(idx + 1);
    map[key] = val;
  }
  return map;
}

export async function SasFunction(
  request: HttpRequest,
  context: InvocationContext,
): Promise<HttpResponseInit> {
  context.log(`Http function processed request for url "${request.url}"`);

  const origin = request.headers.get("origin") || "";
  const allowOrigin =
    origin.startsWith("http://localhost") ||
    origin.startsWith("https://localhost")
      ? origin
      : "*";
  const corsHeaders: Record<string, string> = {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, x-filename",
    "Access-Control-Max-Age": "3600",
  };

  if ((request.method || "").toUpperCase() === "OPTIONS") {
    return { status: 204, headers: corsHeaders };
  }

  try {
    const connectionString = process.env.AzureWebJobsStorage;
    if (!connectionString) {
      return {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ error: "AzureWebJobsStorage not configured" }),
      };
    }

    const params = parseConnectionString(connectionString);
    const accountName = params["AccountName"];
    const accountKey = params["AccountKey"];

    if (!accountName || !accountKey) {
      return {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          error: "Storage account name/key not found in connection string",
        }),
      };
    }

    const containerName = (
      request.query.get("container") ||
      (await request.text()) ||
      process.env.SAS_CONTAINER ||
      "my-container"
    ).toString();

    const sharedKeyCredential = new StorageSharedKeyCredential(
      accountName,
      accountKey,
    );

    // Azure Function hosts can have clock skew vs. the Storage service.
    // Setting startsOn 5 minutes in the past prevents "SAS not yet valid" errors.
    const now = new Date();
    const startsOn = new Date(now.valueOf() - 5 * 60 * 1000); // 5 min buffer
    const expiresOn = new Date(now.valueOf() + 60 * 60 * 1000); // 1 hour from now

    let blobName =
      request.query.get("blobName") ||
      request.query.get("filename") ||
      request.headers.get("x-filename") ||
      "";
    if (!blobName) {
      const rand = Math.random().toString(36).substring(2, 10);
      blobName = `upload-${Date.now()}-${rand}`;
    }

    blobName = blobName.replace(/^\/+/, "");

    const blobPermissions = new BlobSASPermissions();
    blobPermissions.create = true;
    blobPermissions.write = true;
    blobPermissions.read = true;

    const sas = generateBlobSASQueryParameters(
      {
        containerName,
        blobName,
        permissions: blobPermissions,
        startsOn, // ← added
        expiresOn,
        protocol: SASProtocol.Https,
      },
      sharedKeyCredential,
    ).toString();

    const uploadUrl = `https://${accountName}.blob.core.windows.net/${containerName}/${encodeURIComponent(blobName)}?${sas}`;
    const finalUrl = `https://${accountName}.blob.core.windows.net/${containerName}/${encodeURIComponent(blobName)}`;

    return {
      status: 200,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({
        uploadUrl,
        finalUrl,
        blobName,
        expiresOn: expiresOn.toISOString(),
        container: containerName,
      }),
    };
  } catch (err: any) {
    context.log("Failed to create SAS", err);
    return {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ error: String(err) }),
    };
  }
}

app.http("SasFunction", {
  methods: ["GET", "POST"],
  authLevel: "anonymous",
  handler: SasFunction,
});
