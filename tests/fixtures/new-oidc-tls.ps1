[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$KeyPath,
    [Parameter(Mandatory)][string]$CertificatePath
)

$ErrorActionPreference = 'Stop'
$curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
$key = [System.Security.Cryptography.ECDsa]::Create($curve)
try {
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=127.0.0.1', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    $names = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $names.AddIpAddress([System.Net.IPAddress]::Parse('127.0.0.1'))
    $names.AddIpAddress([System.Net.IPAddress]::Parse('127.0.0.2'))
    $names.AddDnsName('localhost')
    $names.AddDnsName('vault.qa.example.test')
    $request.CertificateExtensions.Add($names.Build())
    $usages = [System.Security.Cryptography.OidCollection]::new()
    [void]$usages.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usages, $false)
    )
    $now = [System.DateTimeOffset]::UtcNow
    $certificate = $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddDays(1))
    try {
        [System.IO.File]::WriteAllText($KeyPath, $key.ExportPkcs8PrivateKeyPem())
        [System.IO.File]::WriteAllText($CertificatePath, $certificate.ExportCertificatePem())
    } finally {
        $certificate.Dispose()
    }
} finally {
    $key.Dispose()
}
