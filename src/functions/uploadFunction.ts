import { app, InvocationContext } from "@azure/functions";
import { BlobServiceClient } from "@azure/storage-blob";
import { DefaultAzureCredential } from "@azure/identity";

const MAX_SCAN_ATTEMPTS = 5;

async function scanBlob(
  blob: Buffer,
  context: InvocationContext,
): Promise<boolean> {
  /**
   * Two options — pick one:
   *
   * Option A: Microsoft Defender for Storage (zero-code, recommended)
   *   Enable in Azure Portal → Storage Account → Defender for Cloud → On
   *   Defender tags the blob metadata automatically after scanning.
   *   We read the tag below.
   *
   * Option B: ClamAV (self-hosted, open source)
   *   Deploy ClamAV as a container in the same VNet.
   *   npm install clamscan
   *
   *   import NodeClam from "clamscan";
   *   const clamscan = await new NodeClam().init({
   *     clamdscan: { host: process.env.CLAMAV_HOST, port: 3310 },
   *   });
   *   const { isInfected } = await clamscan.scanBuffer(blob);
   *   return isInfected;
   */

  // Option A — read Defender scan result from blob metadata
  // (Defender scans asynchronously; this function may need to wait or
  //  be triggered by Defender's own Event Grid event instead of raw blob upload)
  return false; // placeholder — replace with real scan call
}

async function notifyInfected(blobName: string, context: InvocationContext) {
  // Wire to Service Bus, SendGrid, or your alerting pipeline
  context.error(`🚨 INFECTED BLOB DETECTED AND DELETED: ${blobName}`);
  // e.g. await serviceBusSender.sendMessages({ body: { blobName, event: "infected" } });
}

async function notifyReady(blobName: string, context: InvocationContext) {
  // Signal to your app that the file is clean and available
  context.log(`✅ Clean blob moved to prod: ${blobName}`);
  // e.g. POST to your API, push to SignalR hub, etc.
}

app.storageBlob("virusScanner", {
  // v4 blob trigger runs on top of Event Grid — near real-time, not polling
  // Requires Event Grid System Topic on the storage account (auto-provisioned)
  path: "quarantine/{blobName}",
  connection: "AzureWebJobsStorage",
  handler: async (blob: Buffer, context: InvocationContext) => {
    const blobName = context.triggerMetadata?.blobName as string;
    context.log(`Scanner triggered for blob: ${blobName}`);

    const credential = new DefaultAzureCredential();
    const blobServiceClient = new BlobServiceClient(
      `https://${process.env.AZURE_STORAGE_ACCOUNT_NAME}.blob.core.windows.net`,
      credential,
    );

    const quarantineClient = blobServiceClient
      .getContainerClient("quarantine")
      .getBlobClient(blobName);

    const prodClient = blobServiceClient
      .getContainerClient("uploads")
      .getBlobClient(blobName);

    const deadLetterClient = blobServiceClient
      .getContainerClient("scan-deadletter")
      .getBlobClient(blobName);

    // --- Idempotency check ---
    // Event Grid delivers at-least-once — this function may fire twice for the same blob
    const alreadyInProd = await prodClient.exists();
    if (alreadyInProd) {
      context.log(`Blob ${blobName} already in prod — cleaning up quarantine`);
      await quarantineClient.deleteIfExists();
      return; // ← return cleanly so Event Grid does NOT retry
    }

    // --- Poison blob guard ---
    // Track how many times this blob has been attempted
    const props = await quarantineClient.getProperties();
    const attempts = parseInt(props.metadata?.scanAttempts ?? "0") + 1;

    if (attempts > MAX_SCAN_ATTEMPTS) {
      context.error(
        `☠️ Blob ${blobName} exceeded max scan attempts — moving to dead-letter`,
      );

      // SAFE ORDER: copy to dead-letter first, then delete quarantine
      const copyPoller = await deadLetterClient.beginCopyFromURL(
        quarantineClient.url,
      );
      await copyPoller.pollUntilDone();
      await quarantineClient.deleteIfExists();

      await notifyInfected(blobName, context);
      return; // return cleanly — no more retries
    }

    // Tag the attempt count back onto the blob before scanning
    await quarantineClient.setMetadata({
      ...props.metadata,
      scanAttempts: attempts.toString(),
    });

    // --- Virus scan ---
    let isInfected: boolean;
    try {
      isInfected = await scanBlob(blob, context);
    } catch (scanErr) {
      context.error(`Scan error on attempt ${attempts}:`, scanErr);
      // Throw so Event Grid retries with exponential backoff
      throw scanErr;
    }

    if (isInfected) {
      context.warn(`🚨 Infected blob: ${blobName} — deleting from quarantine`);
      await quarantineClient.delete();
      await notifyInfected(blobName, context);
      return; // return cleanly — no retry needed
    }

    // --- CLEAN: move to prod ---
    // SAFE ORDER: copy to prod first, delete quarantine after
    // Worst case on crash: blob exists in both containers — harmless, idempotency handles it
    try {
      const copyPoller = await prodClient.beginCopyFromURL(
        quarantineClient.url,
      );
      await copyPoller.pollUntilDone(); // ← await full copy, never fire-and-forget

      // Copy confirmed — now safe to remove from quarantine
      await quarantineClient.deleteIfExists();

      await notifyReady(blobName, context);
      context.log(`Blob ${blobName} successfully moved to prod`);
    } catch (moveErr) {
      context.error(`Failed to move blob ${blobName} to prod:`, moveErr);
      // Throw so Event Grid retries — quarantine blob is still intact
      throw moveErr;
    }
  },
});
