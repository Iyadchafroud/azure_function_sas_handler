import {
  app,
  HttpRequest,
  HttpResponseInit,
  InvocationContext,
} from "@azure/functions";
import { BlobServiceClient } from "@azure/storage-blob";
import { DefaultAzureCredential } from "@azure/identity";

/**
 * Polling endpoint called by React after upload to check scan result.
 *
 * Checks in order:
 *   1. prod container      → status: ready
 *   2. scan-deadletter     → status: deadletter
 *   3. quarantine          → status: scanning (still in progress)
 *   4. none found          → status: not-found
 */
export async function fileStatus(
  req: HttpRequest,
  context: InvocationContext,
): Promise<HttpResponseInit> {
  const blobName = req.params.blobName;

  if (!blobName) {
    return { status: 400, body: "blobName is required" };
  }

  const accountName = process.env.AZURE_STORAGE_ACCOUNT_NAME!;
  const credential = new DefaultAzureCredential();

  const blobServiceClient = new BlobServiceClient(
    `https://${accountName}.blob.core.windows.net`,
    credential,
  );

  // Check prod container first
  const prodBlob = blobServiceClient
    .getContainerClient("uploads")
    .getBlobClient(blobName);

  if (await prodBlob.exists()) {
    return {
      status: 200,
      jsonBody: {
        status: "ready",
        url: `https://${accountName}.blob.core.windows.net/uploads/${blobName}`,
      },
    };
  }

  // Check dead-letter
  const deadLetterBlob = blobServiceClient
    .getContainerClient("scan-deadletter")
    .getBlobClient(blobName);

  if (await deadLetterBlob.exists()) {
    return {
      status: 200,
      jsonBody: { status: "deadletter" },
    };
  }

  // Check quarantine — blob metadata may have infected tag from Defender
  const quarantineBlob = blobServiceClient
    .getContainerClient("quarantine")
    .getBlobClient(blobName);

  if (await quarantineBlob.exists()) {
    const props = await quarantineBlob.getProperties();
    const defenderResult = props.metadata?.["Malware Scanning Scan Result"];

    if (defenderResult === "Malicious") {
      return {
        status: 200,
        jsonBody: { status: "infected" },
      };
    }

    return {
      status: 200,
      jsonBody: { status: "scanning" },
    };
  }

  return {
    status: 404,
    jsonBody: { status: "not-found" },
  };
}

app.http("fileStatus", {
  methods: ["GET"],
  route: "fileStatus/{blobName}",
  authLevel: "function",
  handler: fileStatus,
});
