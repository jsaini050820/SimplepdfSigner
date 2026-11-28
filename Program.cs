using System;
using System.IO;
using System.Threading.Tasks;
using Amazon.Lambda.Core;
using Amazon.S3;
using Amazon.Lambda.S3Events;
using Amazon.S3.Model;

using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using iTextSharp.text.pdf;
using iTextSharp.text.pdf.security;

[assembly: LambdaSerializer(typeof(Amazon.Lambda.Serialization.SystemTextJson.DefaultLambdaJsonSerializer))]

namespace PdfSigningLambda
{
    public class Function
    {
        private static readonly string PfxPassword = "test@123"; // your PFX password
         private readonly string bucketName = "mybucket"; // <--- hardcoded bucket
        private readonly IAmazonS3 s3Client;
         private static readonly string PfxPassword = "test@123"; // your PFX password
         private readonly string bucketName = "mybucket"; // <--- hardcoded bucket
        private readonly IAmazonS3 s3Client;
        public async Task FunctionHandler(S3Event  s3Event, ILambdaContext context)
        {
            var s3Client = new AmazonS3Client();

            foreach (var record in s3Event.Records)
            {
                string bucketName = record.S3.Bucket.Name;
                string key = record.S3.Object.Key;

                string tempInputPdf = $"/tmp/myfile.pdf";
                string tempOutputPdf = $"/tmp/signed.pdf";
                string pfxPath = Path.Combine(AppContext.BaseDirectory, "pdf-signing.pfx");

                // 1️⃣ Download PDF from S3
                var getRequest = new GetObjectRequest
                {
                    BucketName = bucketName,
                    Key = key
                };
                using (var response = await s3Client.GetObjectAsync(getRequest))
                using (var fs = new FileStream(tempInputPdf, FileMode.Create, FileAccess.Write))
                    await response.ResponseStream.CopyToAsync(fs);

                // 2️⃣ Load PFX
                Pkcs12Store pkcs12 = new Pkcs12StoreBuilder().Build();
                using (var fs = new FileStream(pfxPath, FileMode.Open, FileAccess.Read))
                    pkcs12.Load(fs, PfxPassword.ToCharArray());

                string alias = null;
                foreach (string a in pkcs12.Aliases)
                    if (pkcs12.IsKeyEntry(a)) { alias = a; break; }

                AsymmetricKeyParameter privateKey = pkcs12.GetKey(alias)?.Key;
                X509CertificateEntry[] chainEntries = pkcs12.GetCertificateChain(alias);
                Org.BouncyCastle.X509.X509Certificate[] chain = new Org.BouncyCastle.X509.X509Certificate[chainEntries.Length];
                for (int i = 0; i < chainEntries.Length; i++)
                    chain[i] = chainEntries[i].Certificate;

                // 3️⃣ Sign PDF
                using (var reader = new PdfReader(tempInputPdf))
                using (var fsOut = new FileStream(tempOutputPdf, FileMode.Create))
                using (var stamper = PdfStamper.CreateSignature(reader, fsOut, '\0'))
                {
                    PdfSignatureAppearance appearance = stamper.SignatureAppearance;
                    IExternalSignature extSignature = new PrivateKeySignature(privateKey, DigestAlgorithms.SHA256);
                    MakeSignature.SignDetached(
                        appearance,
                        extSignature,
                        chain,
                        null,
                        null,
                        null,
                        0,
                        CryptoStandard.CMS
                    );
                }

                // 4️⃣ Upload signed PDF back to S3
                string signedKey = key.Replace(".pdf", "-signed.pdf"); // or any naming scheme
                var putRequest = new PutObjectRequest
                {
                    BucketName = bucketName,
                    Key = signedKey,
                    FilePath = tempOutputPdf
                };
                await s3Client.PutObjectAsync(putRequest);

                context.Logger.LogLine($"Signed PDF uploaded to s3://{bucketName}/{signedKey}");
            }
        }
    }
}
