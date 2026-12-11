# Custom certificate storage

Keep the ACME account key and the issued certificate in your own storage, such as the Keychain, while the service still issues and renews the certificate.

## Overview

``ManagedCertificate`` reads and writes its state only through ``ManagedCertificateStorage``. The built-in ``ManagedCertificateDirectory`` conforms to the same protocol, and the `storageDirectory:` initializers are shorthand for passing one:

```swift
let certificate = try ManagedCertificate(
    node: node,
    hostname: "web.example.ts.net",
    storage: KeychainCertificateStorage(service: "com.example.web.certificates")
)
```

The storage holds two kinds of values, both of which contain private keys:

| Value | Key | Written |
| --- | --- | --- |
| ``ManagedCertificateAccountKey`` | ACME directory URL | Once, when no key is stored for that authority |
| ``ManagedCertificateCredentials`` | ACME directory URL and hostname | After each issuance, replacing the previous credentials |

Their descriptions and mirrors are redacted. Each exposes its PEM text for storage, and ``ManagedCertificateCredentials/pemRepresentation`` combines the private key and chain into one text, so storage that keeps one item per value can save the pair atomically.

## The contract

- term Order: The manager calls one requirement at a time: ``ManagedCertificateStorage/prepare()`` when ``ManagedCertificate/run()`` starts, then ``ManagedCertificateStorage/accountKey(directoryURL:)`` (and ``ManagedCertificateStorage/saveAccountKey(_:directoryURL:)`` if it returned nil), then ``ManagedCertificateStorage/credentials(hostname:directoryURL:)``, and ``ManagedCertificateStorage/saveCredentials(_:hostname:directoryURL:)`` after each issuance. Calls never overlap for one manager; storage shared by several running managers must keep their values apart and handle concurrency.
- term Atomic replacement: Saving credentials replaces the chain and private key as one unit. After a crash or cancellation, a load returns either the old or the new credentials, never a mixture or a partial write.
- term Validation: The manager parses the account key and validates loaded credentials before use. A key that does not parse ends `run()` with ``ManagedHTTPSError/storage``. Credentials that are expired, mismatched or untrusted are replaced by a new issuance, not an error.
- term Errors: Requirements throw ``ManagedHTTPSError``: `storage` for a failed read or write, `insecureStorage` for state that is not protected as your storage requires, and `cancelled` for cancellation. A failure during startup ends `run()`. A failed save after a renewal keeps the current certificate and retries the save of the already-issued certificate with the usual renewal backoff, ordering a new one only once it has expired, so a failing provider does not use up the authority's duplicate-certificate limit.
- term Protection: Store values with owner-only access and exclude them from logs, crash reports and unencrypted backups. The protocol moves PEM text; it does not make keys hardware-backed or non-exportable.

A missing value is `nil`, not an error. If credentials are lost, the next run issues a new certificate; authorities limit how often the same name can be issued, so do not discard credentials routinely.

## A Keychain sketch

This package does not include Keychain storage. The following sketch shows the building blocks on Apple platforms: one generic-password item per value, available after first unlock, kept on this device and never synchronized. Adapt the accessibility class and access group to your application.

The data protection keychain needs a signed application with a keychain access group. Without one, writes fail with `errSecMissingEntitlement` (-34018) while reads report no item, so the manager would see empty storage and fail only when it saves. Check access in ``ManagedCertificateStorage/prepare()`` (below) if your application can run unentitled.

```swift
import Foundation
import Security
import TailscaleHTTPS

struct KeychainCertificateStorage: ManagedCertificateStorage {
    let service: String

    func accountKey(directoryURL: String) async throws(ManagedHTTPSError) -> ManagedCertificateAccountKey? {
        try read(account: "account\n" + directoryURL).map(ManagedCertificateAccountKey.init(pemRepresentation:))
    }

    func saveAccountKey(_ key: ManagedCertificateAccountKey, directoryURL: String) async throws(ManagedHTTPSError) {
        // Account keys are written once; never replace an existing one.
        try write(key.pemRepresentation, account: "account\n" + directoryURL, replacing: false)
    }

    func credentials(hostname: String, directoryURL: String) async throws(ManagedHTTPSError)
        -> ManagedCertificateCredentials?
    {
        guard let text = try read(account: "certificate\n" + directoryURL + "\n" + hostname) else { return nil }
        return try ManagedCertificateCredentials(pemRepresentation: text)
    }

    func saveCredentials(
        _ credentials: ManagedCertificateCredentials,
        hostname: String,
        directoryURL: String
    ) async throws(ManagedHTTPSError) {
        // One item holds the key and chain, so an update replaces both atomically.
        try write(
            credentials.pemRepresentation,
            account: "certificate\n" + directoryURL + "\n" + hostname,
            replacing: true
        )
    }

    private func query(account: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false,
        ]
    }

    private func read(account: String) throws(ManagedHTTPSError) -> String? {
        var request = query(account: account)
        request[kSecReturnData] = true
        request[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        // `&result` passes a pointer; `unsafe` acknowledges it under strict memory safety.
        switch unsafe SecItemCopyMatching(request as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data else { throw .storage }
            return String(decoding: data, as: UTF8.self)
        case errSecItemNotFound:
            return nil
        default:
            throw .storage
        }
    }

    private func write(_ text: String, account: String, replacing: Bool) throws(ManagedHTTPSError) {
        let data = Data(text.utf8)
        var item = query(account: account)
        item[kSecValueData] = data
        item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = SecItemAdd(item as CFDictionary, nil)
        if added == errSecDuplicateItem, replacing {
            let updated = SecItemUpdate(query(account: account) as CFDictionary, [kSecValueData: data] as CFDictionary)
            guard updated == errSecSuccess else { throw .storage }
        } else if added != errSecSuccess {
            throw .storage
        }
    }
}
```

The default ``ManagedCertificateStorage/prepare()`` does nothing; implement it to check access once at startup, for example to throw `insecureStorage` when the device has no passcode and your policy requires one.

## Moving existing state

``ManagedCertificateDirectory`` keeps the file layout described in <doc:CertificateLifecycle#Directory-layout>, so a directory written before the storage protocol existed is read unchanged. To move to other storage, either let the new storage start empty, which registers a new account and issues a new certificate, or copy the values once: read them from a ``ManagedCertificateDirectory`` for the same path, directory URL and hostname, and save them to the new storage before its first run.
