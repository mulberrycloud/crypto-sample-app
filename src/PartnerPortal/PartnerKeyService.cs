using System.Security.Cryptography;

namespace Ledgerly.PartnerPortal
{
    // Backs the legacy .NET partner admin console. Newer integrations go
    // through the Ruby API; this hasn't been revisited since the console
    // was last touched in 2020.
    public class PartnerKeyService
    {
        public RSA GenerateSigningKey() => RSA.Create(2048);

        // Used for webhook signature verification on the partner portal.
        public ECDsa GenerateWebhookKey() => ECDsa.Create();

        // Legacy key exchange for the older terminal provisioning flow.
        public ECDiffieHellman GenerateAgreementKey() => ECDiffieHellman.Create();

        public byte[] LegacyChecksum(byte[] data)
        {
            using var md5 = MD5.Create();
            return md5.ComputeHash(data);
        }

        public byte[] DecryptLegacyTerminalToken(byte[] token, byte[] key, byte[] iv)
        {
            // A handful of older payment terminals still negotiate TripleDES.
            using var tdes = TripleDES.Create();
            using var decryptor = tdes.CreateDecryptor(key, iv);
            return decryptor.TransformFinalBlock(token, 0, token.Length);
        }
    }
}
