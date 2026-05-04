import { app, HttpRequest, HttpResponseInit, InvocationContext } from "@azure/functions";
import { StorageSharedKeyCredential, generateBlobSASQueryParameters, SASProtocol, ContainerSASPermissions, BlobSASPermissions } from "@azure/storage-blob";

function parseConnectionString(connectionString: string) {
    const parts = connectionString.split(';');
    const map: Record<string, string> = {};
    for (const p of parts) {
        const idx = p.indexOf('=');
        if (idx === -1) continue;
        const key = p.substring(0, idx);
        const val = p.substring(idx + 1);
        map[key] = val;
    }
    return map;
}

export async function SasFunction(request: HttpRequest, context: InvocationContext): Promise<HttpResponseInit> {
    context.log(`Http function processed request for url "${request.url}"`);
    // CORS: allow localhost origins (echo back Origin when it's localhost)
    const origin = (request.headers.get('origin') || '');
    const allowOrigin = (origin.startsWith('http://localhost') || origin.startsWith('https://localhost')) ? origin : '*';
    const corsHeaders: Record<string, string> = {
        'Access-Control-Allow-Origin': allowOrigin,
        'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, x-filename',
        'Access-Control-Max-Age': '3600'
    };

    // Handle preflight quickly
    if ((request.method || '').toUpperCase() === 'OPTIONS') {
        return { status: 204, headers: corsHeaders };
    }

    try {
        const connectionString = process.env.AzureWebJobsStorage;
        if (!connectionString) {
            return { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ error: 'AzureWebJobsStorage not configured' }) };
        }

        const params = parseConnectionString(connectionString);
        const accountName = params['AccountName'];
        const accountKey = params['AccountKey'];

        if (!accountName || !accountKey) {
            return { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ error: 'Storage account name/key not found in connection string' }) };
        }

        const containerName = (request.query.get('container') || (await request.text()) || process.env.SAS_CONTAINER || 'my-container').toString();

        const sharedKeyCredential = new StorageSharedKeyCredential(accountName, accountKey);

        const expiresOn = new Date(new Date().valueOf() + 60 * 60 * 1000); // 1 hour

        // Determine blob name: prefer explicit query/header, otherwise generate one
        let blobName = request.query.get('blobName') || request.query.get('filename') || request.headers.get('x-filename') || '';
        if (!blobName) {
            const rand = Math.random().toString(36).substring(2, 10);
            blobName = `upload-${Date.now()}-${rand}`;
        }

        // If blobName contains path separators, normalize by removing leading slashes
        blobName = blobName.replace(/^\/+/, '');

        // Create permissions for blob upload (create + write). Read may be omitted.
        const blobPermissions = new BlobSASPermissions();
        blobPermissions.create = true;
        blobPermissions.write = true;
        blobPermissions.read = true; // Optional: include read permission if you want the SAS to allow reading the blob as well

        const sas = generateBlobSASQueryParameters(
            {
                containerName,
                blobName,
                permissions: blobPermissions,
                expiresOn,
                protocol: SASProtocol.Https
            },
            sharedKeyCredential
        ).toString();

        const uploadUrl = `https://${accountName}.blob.core.windows.net/${containerName}/${encodeURIComponent(blobName)}?${sas}`;
        const finalUrl = `https://${accountName}.blob.core.windows.net/${containerName}/${encodeURIComponent(blobName)}`;

        return {
            status: 200,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
            body: JSON.stringify({ uploadUrl, finalUrl, blobName, expiresOn: expiresOn.toISOString(), container: containerName })
        };
    } catch (err: any) {
        context.log('Failed to create SAS', err);
        return { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ error: String(err) }) };
    }
}

app.http('SasFunction', {
    methods: ['GET', 'POST'],
    authLevel: 'anonymous',
    handler: SasFunction
});
