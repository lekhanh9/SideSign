//
//  AnisetteDataManager.swift
//  SideSign
//
//  Created by Magesh K on 30/08/26.
//  Copyright © 2026 SideSign. All rights reserved.
//

import Foundation
import Crypto
#if canImport(AnisetteToolkit)
import AnisetteToolkit
#endif

public enum AnisetteMode: Sendable, Equatable, Codable, Hashable {
    case remote(server: URL)
    case localODA(libsDir: URL, provisioningDir: URL? = nil)
    case remoteODA(sourceURL: URL, fallbackURL: URL? = nil)
}

public struct ODAInfo: Codable, Equatable, Sendable {
    public let url: String?
    public let base64Payload: String?
    public let sha256: String?

    enum CodingKeys: String, CodingKey {
        case url
        case sha256
        case sha
        case s
        case l
        case payload
        case data
        case libraries
    }

    public init(url: String? = nil, base64Payload: String? = nil, sha256: String? = nil) {
        self.url = url
        self.base64Payload = base64Payload
        self.sha256 = sha256
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let decodedSha = (try? container.decodeIfPresent(String.self, forKey: .sha256))
            ?? (try? container.decodeIfPresent(String.self, forKey: .sha))
            ?? (try? container.decodeIfPresent(String.self, forKey: .s))
        self.sha256 = decodedSha

        var decodedL: String? = try? container.decodeIfPresent(String.self, forKey: .l)
        if decodedL == nil { decodedL = try? container.decodeIfPresent(String.self, forKey: .libraries) }
        if decodedL == nil { decodedL = try? container.decodeIfPresent(String.self, forKey: .payload) }
        if decodedL == nil { decodedL = try? container.decodeIfPresent(String.self, forKey: .data) }
        let lVal = decodedL
        let urlVal = try? container.decodeIfPresent(String.self, forKey: .url)

        if let raw = lVal ?? urlVal {
            if raw.hasPrefix("http://") || raw.hasPrefix("https://") {
                self.url = raw
                self.base64Payload = nil
            } else {
                self.url = nil
                self.base64Payload = raw
            }
        } else {
            self.url = nil
            self.base64Payload = nil
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(url, forKey: .url)
        try container.encodeIfPresent(base64Payload, forKey: .l)
        try container.encodeIfPresent(sha256, forKey: .s)
    }
}

public enum ODAValue: Codable, Equatable, Sendable {
    case path(String)
    case direct(ODAInfo)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let stringVal = try? container.decode(String.self) {
            self = .path(stringVal)
        } else if let info = try? container.decode(ODAInfo.self) {
            self = .direct(info)
        } else {
            throw DecodingError.typeMismatch(
                ODAValue.self,
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Expected String or ODAInfo dictionary for 'oda'"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .path(let path):
            try container.encode(path)
        case .direct(let info):
            try container.encode(info)
        }
    }
}

public struct AnisetteServerItem: Codable, Identifiable, Hashable, Sendable {
    public var id: String { address }
    public var name: String
    public var address: String
    public var isHidden: Bool

    enum CodingKeys: String, CodingKey {
        case name
        case address
        case url
        case isHidden
    }

    public init(name: String, address: String, isHidden: Bool = false) {
        self.name = name
        self.address = address
        self.isHidden = isHidden
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = (try? container.decode(String.self, forKey: .name)) ?? ""
        self.address = (try? container.decode(String.self, forKey: .address))
            ?? (try? container.decode(String.self, forKey: .url)) ?? ""
        self.isHidden = (try? container.decode(Bool.self, forKey: .isHidden)) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(name, forKey: .name)
        try container.encode(address, forKey: .address)
        try container.encode(isHidden, forKey: .isHidden)
    }
}

public struct AnisetteServerData: Codable, Sendable {
    public let servers: [AnisetteServerItem]
    public let oda: ODAValue?

    enum CodingKeys: String, CodingKey {
        case servers
        case oda
    }

    public init(servers: [AnisetteServerItem], oda: ODAValue? = nil) {
        self.servers = servers
        self.oda = oda
    }

    public init(from decoder: Decoder) throws {
        if let container = try? decoder.container(keyedBy: CodingKeys.self) {
            self.servers = (try? container.decode([AnisetteServerItem].self, forKey: .servers)) ?? []
            self.oda = try? container.decodeIfPresent(ODAValue.self, forKey: .oda)
        } else if let array = try? decoder.singleValueContainer().decode([AnisetteServerItem].self) {
            self.servers = array
            self.oda = nil
        } else {
            self.servers = []
            self.oda = nil
        }
    }
}

public enum AnisetteError: LocalizedError, Sendable {
    case modeNotConfigured
    case invalidServerSourceURL
    case missingODAEntry
    case downloadFailed(String)
    case sha256Mismatch(expected: String, actual: String)
    case invalidBase64Payload
    case decompressionFailed(String)
    case missingRequiredLibs([String])
    case appGroupContainerNotFound
    case providerNotReady(String)
    case invalidAnisetteData
    case badServerResponse(statusCode: Int, payload: String)
    case noServersConfigured
    case allServersFailed
    case invalidURL
    case outdatedV1Server(server: URL, reason: String? = nil)
    case serverListFetchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .modeNotConfigured:
            return "No Anisette operating mode is configured. Set activeMode or pass a mode parameter."
        case .invalidServerSourceURL:
            return "Invalid Anisette server list source URL."
        case .invalidURL:
            return "Invalid URL provided for Anisette endpoint."
        case .missingODAEntry:
            return "No 'oda' configuration found in Anisette servers JSON."
        case .downloadFailed(let reason):
            return "Failed to download On-Device Anisette package: \(reason)"
        case .sha256Mismatch(let expected, let actual):
            return "SHA-256 checksum mismatch for On-Device Anisette package (expected \(expected), got \(actual))."
        case .invalidBase64Payload:
            return "Downloaded On-Device Anisette payload is not valid Base64 data."
        case .decompressionFailed(let reason):
            return "Failed to decompress On-Device Anisette archive: \(reason)"
        case .missingRequiredLibs(let names):
            return "Required CoreADI binaries (\(names.joined(separator: ", "))) were not found."
        case .appGroupContainerNotFound:
            return "Shared App Group container URL could not be resolved."
        case .providerNotReady(let reason):
            return "Local Anisette provider is not ready: \(reason)"
        case .invalidAnisetteData:
            return "Failed to construct valid AnisetteData from local or remote Anisette headers."
        case .badServerResponse(let statusCode, let payload):
            return "Anisette server returned HTTP status \(statusCode): \(payload)"
        case .noServersConfigured:
            return "No working anisette servers configured."
        case .allServersFailed:
            return "All configured Anisette servers failed to respond with valid Anisette data."
        case .outdatedV1Server(let url, let reason):
            if let reason = reason, !reason.isEmpty {
                return "V3 Anisette is unavailable on '\(url.absoluteString)' (\(reason)). Operating in legacy V1 mode (shared device identity)."
            } else {
                return "Anisette server '\(url.absoluteString)' is operating in outdated V1 mode (shared device identity)."
            }
        case .serverListFetchFailed(let reason):
            return "Failed to fetch server list: \(reason)"
        }
    }
}

public final class AnisetteDataManager: @unchecked Sendable {
    public static let shared = AnisetteDataManager()

    public static func validateLibrariesExist(at directory: URL) -> Bool {
        #if canImport(AnisetteToolkit)
        return AnisetteBinaryManager.areBinariesReady(in: directory)
        #else
        let fm = FileManager.default
        return Constants.Anisette.Libraries.requiredNames.allSatisfy {
            fm.fileExists(atPath: directory.appendingPathComponent($0).path)
        }
        #endif
    }

    public var activeMode: AnisetteMode?
    public let baseAnisetteDirectory: URL
    #if canImport(AnisetteToolkit)
    private let odaLock = NSLock()
    private var toolkitClient: AnisetteToolkit.AnisetteClient?
    #endif
    private var isCaching: Bool = false

    private struct RemoteAnisetteCacheEntry {
        let serverURL: URL
        let identifier: UUID
        let data: AnisetteData
        let newAdiBlob: Data?
        let timestamp: Date
    }
    private var remoteCache: RemoteAnisetteCacheEntry?

    public func clearCache() {
        remoteCache = nil
    }

    public static var defaultBaseDirectory: URL {
        #if os(tvOS)
        if let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first {
            return caches.appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
        }
        #elseif os(iOS) || os(watchOS) || os(visionOS)
        if let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            return appSupport.appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
        }
        #endif

        let env = ProcessInfo.processInfo.environment
        if let xdgConfig = env[Constants.Session.envXDGConfig], !xdgConfig.isEmpty {
            return URL(fileURLWithPath: xdgConfig).appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
        }
        if let appData = env[Constants.Session.envAppData], !appData.isEmpty {
            return URL(fileURLWithPath: appData).appendingPathComponent(Constants.Session.defaultDirName, isDirectory: true)
        }
        let home = env[Constants.Session.envHome] ?? NSHomeDirectory()
        return URL(fileURLWithPath: home, isDirectory: true).appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
    }

    public init(mode: AnisetteMode? = nil, baseDirectory: URL? = nil) {
        self.activeMode = mode
        self.baseAnisetteDirectory = baseDirectory ?? Self.defaultBaseDirectory
    }

    public func setMode(_ mode: AnisetteMode) {
        self.activeMode = mode
    }

    public var localLibsDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.localLibsSubdirectory, isDirectory: true)
    }

    public var remoteLibsDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.remoteLibsSubdirectory, isDirectory: true)
    }

    public var provisioningDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.provisioningSubdirectory, isDirectory: true)
    }

    public var libsDir: URL {
        if Self.validateLibrariesExist(at: localLibsDir) {
            return localLibsDir
        }
        return remoteLibsDir
    }

    public func isReady() -> Bool {
        Self.validateLibrariesExist(at: libsDir)
    }

    public static func validateServer(url: URL, strict: Bool = false) async -> Bool {
        let v3URL = url.appendingPathComponent("v3").appendingPathComponent("client_info")
        var v3Req = URLRequest(url: v3URL)
        v3Req.timeoutInterval = Constants.Anisette.serverValidationTimeout
        v3Req.httpMethod = "GET"
        #if canImport(Darwin)
        v3Req.cachePolicy = .reloadIgnoringLocalCacheData
        #endif

        if let (data, response) = try? await URLSession.shared.data(for: v3Req),
           let httpResp = response as? HTTPURLResponse, httpResp.isSuccess {
            if !strict { return true }
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               json["client_info"] != nil || json["user_agent"] != nil {
                return true
            }
        }

        var rootReq = URLRequest(url: url)
        rootReq.timeoutInterval = Constants.Anisette.serverValidationTimeout
        rootReq.httpMethod = "GET"
        #if canImport(Darwin)
        rootReq.cachePolicy = .reloadIgnoringLocalCacheData
        #endif

        if let (data, response) = try? await URLSession.shared.data(for: rootReq),
           let httpResp = response as? HTTPURLResponse, httpResp.isSuccess {
            if !strict { return true }
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: String],
               (try? parseAnisetteData(from: json)) != nil {
                return true
            }
        }

        return false
    }

    public static func validateAndCreateAnisetteData(from headers: AnisetteRequestHeaders) throws -> AnisetteData {
        let dict = AnisetteHeadersDTO.toDictionary(from: headers)
        return try validateAndCreateAnisetteData(from: dict)
    }

    public static func validateAndCreateAnisetteData(from dictionary: [String: String]) throws -> AnisetteData {
        let requiredKeys: [String] = [
            Constants.Anisette.Headers.machineID,
            Constants.Anisette.Headers.oneTimePassword,
            Constants.Anisette.Headers.localUserID,
            Constants.Anisette.Headers.routingInfo,
            Constants.Anisette.Headers.deviceID,
            Constants.Anisette.Headers.serialNumber,
            Constants.Anisette.Headers.clientInfo,
            Constants.Anisette.Headers.userAgent,
            Constants.Anisette.Headers.clientTime,
            Constants.Anisette.Headers.locale,
            Constants.Anisette.Headers.timeZone
        ]

        var missingKeys: [String] = []
        for key in requiredKeys {
            if let value = dictionary[key], !value.isEmpty {
                continue
            }
            missingKeys.append(key)
        }

        guard missingKeys.isEmpty else {
            throw DeveloperPortalError.invalidAnisetteData(
                cause: "Missing required Anisette keys: \(missingKeys.joined(separator: ", "))"
            )
        }

        return AnisetteData(
            machineID: dictionary[Constants.Anisette.Headers.machineID]!,
            oneTimePassword: dictionary[Constants.Anisette.Headers.oneTimePassword]!,
            localUserID: dictionary[Constants.Anisette.Headers.localUserID]!,
            routingInfo: dictionary[Constants.Anisette.Headers.routingInfo]!,
            deviceID: dictionary[Constants.Anisette.Headers.deviceID]!,
            serialNumber: dictionary[Constants.Anisette.Headers.serialNumber]!,
            clientInfo: dictionary[Constants.Anisette.Headers.clientInfo]!,
            userAgent: dictionary[Constants.Anisette.Headers.userAgent]!,
            clientTime: dictionary[Constants.Anisette.Headers.clientTime]!,
            locale: dictionary[Constants.Anisette.Headers.locale]!,
            timeZone: dictionary[Constants.Anisette.Headers.timeZone]!
        )
    }

    public static func parseAnisetteData(
        from dictionary: [String: String]
    ) throws -> AnisetteData {
        try validateAndCreateAnisetteData(from: dictionary)
    }

    public static func safeTimeZoneAbbreviation(for timeZone: TimeZone, date: Date = Date()) -> String {
        SideSign.safeTimeZoneAbbreviation(for: timeZone, date: date)
    }

    public static func toHTTPHeaders(data: AnisetteData) -> [String: String] {
        AnisetteHeadersDTO.toDictionary(from: data.toRequestHeaders())
    }

    public func fetchAnisetteData(
        mode: AnisetteMode? = nil,
        identifier: UUID,
        existingAdiBlob: Data? = nil,
        headers: AnisetteRequestHeaders? = nil,
        onError: (@Sendable (Error) async throws -> Bool)? = nil
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        guard let resolvedMode = mode ?? self.activeMode else {
            throw AnisetteError.modeNotConfigured
        }

        switch resolvedMode {
        case .remote(let serverURL):
            if let cache = remoteCache,
               cache.serverURL == serverURL,
               cache.identifier == identifier,
               Date().timeIntervalSince(cache.timestamp) < Constants.Anisette.remoteCacheDuration {
                debugLog("[AnisetteDataManager] Reusing cached remote Anisette data for \(serverURL.absoluteString) (age: \(String(format: "%.1fs", Date().timeIntervalSince(cache.timestamp))))")
                return (cache.data, cache.newAdiBlob)
            }

            do {
                let result = try await fetchFromRemoteServer(
                    serverURL: serverURL,
                    identifier: identifier,
                    existingAdiBlob: existingAdiBlob,
                    headers: headers,
                    onError: onError
                )
                remoteCache = RemoteAnisetteCacheEntry(
                    serverURL: serverURL,
                    identifier: identifier,
                    data: result.data,
                    newAdiBlob: result.newAdiBlob,
                    timestamp: Date()
                )
                return result
            } catch {
                if remoteCache?.serverURL == serverURL {
                    remoteCache = nil
                }
                if let errorHandler = onError {
                    let shouldContinue = try await errorHandler(error)
                    if !shouldContinue { throw error }
                }
                throw error
            }

        case .localODA(let libDir, let prov):
            return try await fetchFromOnDeviceToolkit(
                binsDir: libDir,
                storageDir: prov ?? provisioningDir,
                ipswOverrideURL: nil,
                existingAdiBlob: existingAdiBlob,
                headers: headers
            )

        case .remoteODA(let sourceURL, _):
            let ipswOverride: URL? = sourceURL.pathExtension.lowercased() == "ipsw" ? sourceURL : nil
            return try await fetchFromOnDeviceToolkit(
                binsDir: libsDir,
                storageDir: provisioningDir,
                ipswOverrideURL: ipswOverride,
                existingAdiBlob: existingAdiBlob,
                headers: headers
            )
        }
    }

    // MARK: - On-Device Anisette via AnisetteToolkit (Unicorn ARM64 TCI, ZERO JIT, Apple CDN IPSW)

    private func fetchFromOnDeviceToolkit(
        binsDir: URL,
        storageDir: URL,
        ipswOverrideURL: URL?,
        existingAdiBlob: Data?,
        headers: AnisetteRequestHeaders?
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        #if canImport(AnisetteToolkit)
        let fm = FileManager.default
        try fm.createDirectory(at: binsDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: storageDir, withIntermediateDirectories: true)

        // CoreADI (`adid`) stores adi.pb under `storageDir/Library/adi.pb`
        let adiLibraryDir = storageDir.appendingPathComponent("Library", isDirectory: true)
        try fm.createDirectory(at: adiLibraryDir, withIntermediateDirectories: true)
        let adiFileURL = adiLibraryDir.appendingPathComponent("adi.pb")
        let legacyAdiFileURL = storageDir.appendingPathComponent("adi.pb")

        let detected = AnisetteDeviceIdentity.current(storageDirectory: storageDir)
        let client = getOrCreateToolkitClient(
            binsDir: binsDir,
            storageDir: storageDir,
            detected: detected,
            headers: headers
        )

        if let blob = existingAdiBlob, !blob.isEmpty {
            if !fm.fileExists(atPath: adiFileURL.path) {
                try? blob.write(to: adiFileURL, options: .atomic)
            }
        } else {
            // Keychain has no adi.pb (fresh install or user tapped Reset adi.pb):
            // remove any stale on-disk adi.pb so CoreADI provisions cleanly with current ClientInfo.
            if fm.fileExists(atPath: adiFileURL.path) {
                try? fm.removeItem(at: adiFileURL)
            }
            if fm.fileExists(atPath: legacyAdiFileURL.path) {
                try? fm.removeItem(at: legacyAdiFileURL)
            }
            if client.isReady {
                client.eraseProvisioning(dsid: AnisetteClientConfig.anonymousMachineDSID)
                client.eraseProvisioning(dsid: 0)
            }
        }

        if !client.isReady {
            let source: AnisetteBinarySource
            if AnisetteBinaryManager.areBinariesReady(in: binsDir) {
                source = .localDirectory(binsDir)
            } else if let ipswURL = ipswOverrideURL {
                source = .appleOfficialIPSW(url: ipswURL)
            } else {
                source = .appleOfficialIPSW()
            }
            debugLog("[AnisetteDataManager] Preparing On-Device AnisetteToolkit (Unicorn TCI) from \(source)...")
            try await client.prepareAndInitialize(from: source)
        }

        var customDict: [String: String] = [:]
        if let ci = headers?.clientInfo, !ci.isEmpty {
            customDict["X-MMe-Client-Info"] = ci
            customDict["X-Mme-Client-Info"] = ci
        }
        if let ua = headers?.userAgent, !ua.isEmpty { customDict["User-Agent"] = ua }
        if let devId = headers?.deviceID, !devId.isEmpty { customDict["X-Mme-Device-Id"] = devId }
        if let lu = headers?.localUserID, !lu.isEmpty { customDict["X-Apple-I-MD-LU"] = lu }
        if let rinfo = headers?.routingInfo, !rinfo.isEmpty { customDict["X-Apple-I-MD-RINFO"] = rinfo }
        if let serial = headers?.serialNumber, !serial.isEmpty { customDict["X-Apple-I-SRL-NO"] = serial }
        if let loc = headers?.locale, !loc.isEmpty { customDict["X-Apple-Locale"] = loc }
        if let tz = headers?.timeZone, !tz.isEmpty { customDict["X-Apple-I-TimeZone"] = tz }

        let generated = try await client.getAnisetteData(
            dsid: 0,
            autoProvision: true,
            customHeaders: customDict
        )

        var freshBlob: Data? = nil
        let persistedURL = fm.fileExists(atPath: adiFileURL.path) ? adiFileURL : legacyAdiFileURL
        if let diskBlob = try? Data(contentsOf: persistedURL), !diskBlob.isEmpty,
           diskBlob != existingAdiBlob {
            freshBlob = diskBlob
        }

        let resolvedUA = (headers?.userAgent?.isEmpty == false ? headers?.userAgent : nil) ?? client.config.userAgent
        let result = AnisetteData(
            machineID: generated.machineID,
            oneTimePassword: generated.oneTimePassword,
            localUserID: generated.localUserID,
            routingInfo: String(generated.routingInfo),
            deviceID: generated.deviceUniqueIdentifier,
            serialNumber: generated.deviceSerialNumber,
            clientInfo: generated.deviceDescription,
            userAgent: resolvedUA,
            clientTime: generated.clientTimeString,
            locale: generated.locale,
            timeZone: generated.timeZone
        )
        return (result, freshBlob)
        #else
        throw AnisetteError.providerNotReady("On-device CoreADI Anisette is only supported on Apple platforms.")
        #endif
    }

    #if canImport(AnisetteToolkit)
    private func getOrCreateToolkitClient(
        binsDir: URL,
        storageDir: URL,
        detected: AnisetteDeviceIdentity,
        headers: AnisetteRequestHeaders?
    ) -> AnisetteToolkit.AnisetteClient {
        odaLock.lock()
        defer { odaLock.unlock() }
        if let existing = toolkitClient,
           existing.config.binariesDirectory.standardizedFileURL == binsDir.standardizedFileURL,
           existing.config.storageDirectory.standardizedFileURL == storageDir.standardizedFileURL {
            return existing
        }
        let resolvedDeviceID = (headers?.deviceID?.isEmpty == false ? headers?.deviceID : nil) ?? detected.deviceID
        let resolvedLocalUserID = (headers?.localUserID?.isEmpty == false ? headers?.localUserID : nil)
            ?? Data(resolvedDeviceID.utf8).base64EncodedString()
        let resolvedClientInfo = (headers?.clientInfo?.isEmpty == false ? headers?.clientInfo : nil) ?? Constants.Anisette.defaultClientInfo
        let resolvedUserAgent = (headers?.userAgent?.isEmpty == false ? headers?.userAgent : nil) ?? Constants.Anisette.defaultUserAgent
        let resolvedLocale = (headers?.locale?.isEmpty == false ? headers?.locale : nil) ?? detected.locale
        let resolvedTimeZone = (headers?.timeZone?.isEmpty == false ? headers?.timeZone : nil) ?? detected.timeZone
        let resolvedSerial = (headers?.serialNumber?.isEmpty == false ? headers?.serialNumber : nil) ?? "0"
        let resolvedRinfo = headers?.routingInfo.flatMap(UInt64.init) ?? AnisetteClientConfig.defaultRoutingInfo

        let config = AnisetteClientConfig(
            binariesDirectory: binsDir,
            storageDirectory: storageDir,
            deviceID: resolvedDeviceID,
            localUserID: resolvedLocalUserID,
            clientInfo: resolvedClientInfo,
            userAgent: resolvedUserAgent,
            serialNumber: resolvedSerial,
            locale: resolvedLocale,
            timeZone: resolvedTimeZone,
            defaultRoutingInfo: resolvedRinfo
        )
        let client = AnisetteToolkit.AnisetteClient(config: config)
        toolkitClient = client
        return client
    }
    #endif

    // MARK: - Remote Anisette Server (V3 + V1 Fallback)

    private func fetchFromRemoteServer(
        serverURL: URL,
        identifier: UUID,
        existingAdiBlob: Data?,
        headers: AnisetteRequestHeaders?,
        onError: (@Sendable (Error) async throws -> Bool)?
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        let provider = RemoteAnisetteDataProvider(serverURL: serverURL)
        let idBytes = withUnsafeBytes(of: identifier.uuid) { Array($0) }
        var serverClientInfo = headers?.clientInfo ?? Constants.Anisette.defaultClientInfo
        var serverUserAgent = headers?.userAgent ?? Constants.Anisette.defaultUserAgent
        var isV3Server = false

        // Probe /v3/client_info
        let baseURL = serverURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if let infoURL = URL(string: "\(baseURL)/v3/client_info") {
            var infoReq = URLRequest(url: infoURL)
            infoReq.timeoutInterval = Constants.Anisette.remoteRequestTimeout
            infoReq.cachePolicy = .reloadIgnoringLocalCacheData
            if let (data, resp) = try? await URLSession.shared.data(for: infoReq),
               let http = resp as? HTTPURLResponse, http.isSuccess,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                if let ci = json["client_info"] as? String, !ci.isEmpty {
                    serverClientInfo = ci
                    isV3Server = true
                }
                if let ua = json["user_agent"] as? String, !ua.isEmpty {
                    serverUserAgent = ua
                    isV3Server = true
                }
            }
        }

        var currentBlob = existingAdiBlob ?? Data()
        var freshBlob: Data? = nil

        if isV3Server {
            if currentBlob.isEmpty {
                let provisioned = try await provisionRemoteV3(
                    provider: provider,
                    identifier: identifier,
                    idBytes: idBytes,
                    clientInfo: serverClientInfo,
                    userAgent: serverUserAgent,
                    headers: headers
                )
                currentBlob = provisioned
                freshBlob = provisioned
            }

            do {
                let resp = try await provider.getAnisetteHeaders(
                    libDir: "",
                    provisioningDir: "",
                    identifier: idBytes,
                    adiPb: Array(currentBlob)
                )
                let data = buildAnisetteData(
                    from: resp,
                    identifier: identifier,
                    fallbackClientInfo: serverClientInfo,
                    fallbackUserAgent: serverUserAgent,
                    headers: headers
                )
                return (data, freshBlob)
            } catch {
                // Re-provision once if existing adi_pb was rejected/expired
                if freshBlob == nil {
                    let provisioned = try await provisionRemoteV3(
                        provider: provider,
                        identifier: identifier,
                        idBytes: idBytes,
                        clientInfo: serverClientInfo,
                        userAgent: serverUserAgent,
                        headers: headers
                    )
                    let resp = try await provider.getAnisetteHeaders(
                        libDir: "",
                        provisioningDir: "",
                        identifier: idBytes,
                        adiPb: Array(provisioned)
                    )
                    let data = buildAnisetteData(
                        from: resp,
                        identifier: identifier,
                        fallbackClientInfo: serverClientInfo,
                        fallbackUserAgent: serverUserAgent,
                        headers: headers
                    )
                    return (data, provisioned)
                }
                throw error
            }
        } else {
            // V1 legacy server warning callback
            let v1Err = AnisetteError.outdatedV1Server(server: serverURL, reason: "V3 /v3/client_info unavailable")
            if let handler = onError {
                let ok = try await handler(v1Err)
                if !ok { throw v1Err }
            }
            let resp = try await provider.getAnisetteHeaders(
                libDir: "",
                provisioningDir: "",
                identifier: idBytes,
                adiPb: []
            )
            let data = buildAnisetteData(
                from: resp,
                identifier: identifier,
                fallbackClientInfo: serverClientInfo,
                fallbackUserAgent: serverUserAgent,
                headers: headers
            )
            return (data, nil)
        }
    }

    private func provisionRemoteV3(
        provider: RemoteAnisetteDataProvider,
        identifier: UUID,
        idBytes: [UInt8],
        clientInfo: String,
        userAgent: String,
        headers: AnisetteRequestHeaders?
    ) async throws -> Data {
        var startURL = AnisetteConstants.URLs.startProvisioning
        var finishURL = AnisetteConstants.URLs.finishProvisioning

        // 1. Lookup GrandSlam URLs
        let lookupReq = makeProvisioningRequest(
            url: Constants.Anisette.URLs.grandSlamLookup,
            method: "GET",
            identifier: identifier,
            clientInfo: clientInfo,
            userAgent: userAgent,
            headers: headers
        )
        if let (lookupData, lookupResp) = try? await URLSession.shared.data(for: lookupReq),
           let http = lookupResp as? HTTPURLResponse, http.isSuccess,
           let plist = try? PropertyListSerialization.propertyList(from: lookupData, options: [], format: nil) as? [String: Any],
           let urls = plist["urls"] as? [String: String] {
            if let s = urls["midStartProvisioning"], let u = URL(string: s) { startURL = u }
            if let f = urls["midFinishProvisioning"], let u = URL(string: f) { finishURL = u }
        }

        // 2. Request SPIM
        var startReq = makeProvisioningRequest(
            url: startURL,
            method: "POST",
            identifier: identifier,
            clientInfo: clientInfo,
            userAgent: userAgent,
            headers: headers
        )
        startReq.httpBody = try PropertyListSerialization.data(
            fromPropertyList: ["Header": [String: Any](), "Request": [String: Any]()],
            format: .xml,
            options: 0
        )
        let (startData, startResp) = try await URLSession.shared.data(for: startReq)
        guard let startHTTP = startResp as? HTTPURLResponse, startHTTP.isSuccess else {
            let code = (startResp as? HTTPURLResponse)?.safeStatusCode ?? -1
            throw AnisetteError.badServerResponse(statusCode: code, payload: "GrandSlam startMachineProvisioning failed")
        }
        guard let startPlist = try PropertyListSerialization.propertyList(from: startData, options: [], format: nil) as? [String: Any],
              let startBody = startPlist["Response"] as? [String: Any],
              let spimB64 = startBody["spim"] as? String,
              let spim = Data(base64Encoded: spimB64), !spim.isEmpty else {
            throw AnisetteError.invalidAnisetteData
        }

        // 3. Remote v3 WebSocket startProvision -> CPIM
        let (cpim, session) = try await provider.startProvision(
            libDir: "",
            provisioningDir: "",
            identifier: idBytes,
            spim: Array(spim)
        )

        // 4. Send CPIM to Apple -> PTM + TK
        var finishReq = makeProvisioningRequest(
            url: finishURL,
            method: "POST",
            identifier: identifier,
            clientInfo: clientInfo,
            userAgent: userAgent,
            headers: headers
        )
        finishReq.httpBody = try PropertyListSerialization.data(
            fromPropertyList: [
                "Header": [String: Any](),
                "Request": ["cpim": cpim.base64EncodedString()]
            ],
            format: .xml,
            options: 0
        )
        let (finData, finResp) = try await URLSession.shared.data(for: finishReq)
        guard let finHTTP = finResp as? HTTPURLResponse, finHTTP.isSuccess else {
            let code = (finResp as? HTTPURLResponse)?.safeStatusCode ?? -1
            throw AnisetteError.badServerResponse(statusCode: code, payload: "GrandSlam finishMachineProvisioning failed")
        }
        guard let finPlist = try PropertyListSerialization.propertyList(from: finData, options: [], format: nil) as? [String: Any],
              let finBody = finPlist["Response"] as? [String: Any],
              let ptmB64 = finBody["ptm"] as? String, let ptm = Data(base64Encoded: ptmB64),
              let tkB64 = finBody["tk"] as? String, let tk = Data(base64Encoded: tkB64) else {
            throw AnisetteError.invalidAnisetteData
        }

        // 5. Remote v3 WebSocket endProvision -> adi.pb
        return try await provider.endProvision(
            libDir: "",
            provisioningDir: "",
            identifier: idBytes,
            session: session,
            ptm: Array(ptm),
            tk: Array(tk)
        )
    }

    private func makeProvisioningRequest(
        url: URL,
        method: String,
        identifier: UUID,
        clientInfo: String,
        userAgent: String,
        headers: AnisetteRequestHeaders?
    ) -> URLRequest {
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = Constants.Anisette.remoteRequestTimeout
        let devID = (headers?.deviceID?.isEmpty == false ? headers?.deviceID : nil) ?? identifier.uuidString.uppercased()
        let lu = (headers?.localUserID?.isEmpty == false ? headers?.localUserID : nil) ?? computeSHA256HexUpper(devID)
        let fmt = ISO8601DateFormatter()
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        fmt.formatOptions = [.withInternetDateTime]

        req.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        req.setValue(devID, forHTTPHeaderField: "X-Mme-Device-Id")
        req.setValue(lu, forHTTPHeaderField: "X-Apple-I-MD-LU")
        req.setValue(headers?.serialNumber ?? "0", forHTTPHeaderField: "X-Apple-I-SRL-NO")
        req.setValue(headers?.locale ?? "en_US", forHTTPHeaderField: "X-Apple-Locale")
        req.setValue(headers?.timeZone ?? Self.safeTimeZoneAbbreviation(for: .current), forHTTPHeaderField: "X-Apple-I-TimeZone")
        req.setValue(fmt.string(from: Date()), forHTTPHeaderField: "X-Apple-I-Client-Time")
        return req
    }

    private func buildAnisetteData(
        from resp: AnisetteDataResponse,
        identifier: UUID,
        fallbackClientInfo: String,
        fallbackUserAgent: String,
        headers: AnisetteRequestHeaders?
    ) -> AnisetteData {
        let fmt = ISO8601DateFormatter()
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        fmt.formatOptions = [.withInternetDateTime]

        let devID = resp.deviceID ?? headers?.deviceID ?? identifier.uuidString.uppercased()
        let lu = resp.localUserID ?? headers?.localUserID ?? computeSHA256HexUpper(devID)
        let rinfo = resp.routingInfo ?? headers?.routingInfo ?? "17106176"
        let serial = resp.serialNumber ?? headers?.serialNumber ?? "0"
        let ci = resp.clientInfo ?? headers?.clientInfo ?? fallbackClientInfo
        let ua = resp.userAgent ?? headers?.userAgent ?? fallbackUserAgent
        let ctime = resp.clientTime ?? fmt.string(from: Date())
        let locale = resp.locale ?? headers?.locale ?? "en_US"
        let tz = resp.timeZone ?? headers?.timeZone ?? Self.safeTimeZoneAbbreviation(for: .current)

        return AnisetteData(
            machineID: resp.machineID,
            oneTimePassword: resp.oneTimePassword,
            localUserID: lu,
            routingInfo: rinfo,
            deviceID: devID,
            serialNumber: serial,
            clientInfo: ci,
            userAgent: ua,
            clientTime: ctime,
            locale: locale,
            timeZone: tz
        )
    }

    public func fetchAnisetteDataWithFailover(
        servers: [URL],
        startIndex: Int = 0,
        identifier: UUID,
        existingAdiBlob: Data? = nil,
        headers: AnisetteRequestHeaders? = nil,
        onError: (@Sendable (Error) async throws -> Bool)? = nil,
        onSuccess: (@Sendable (URL) -> Void)? = nil
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        guard !servers.isEmpty else {
            debugLog("[Anisette Failover] Failed: No servers configured.")
            throw AnisetteError.noServersConfigured
        }

        let start = (startIndex >= 0 && startIndex < servers.count) ? startIndex : 0
        var lastError: Error?

        debugLog("[Anisette Failover] Starting failover across \(servers.count) servers (start index: \(start))...")

        for triedCount in 0..<servers.count {
            let currentIndex = (start + triedCount) % servers.count
            let serverURL = servers[currentIndex]
            debugLog("[Anisette Failover] Attempting server [\(triedCount + 1)/\(servers.count)]: \(serverURL.absoluteString)...")
            do {
                let result = try await fetchAnisetteData(
                    mode: .remote(server: serverURL),
                    identifier: identifier,
                    existingAdiBlob: existingAdiBlob,
                    headers: headers,
                    onError: onError
                )
                debugLog("[Anisette Failover] Successfully acquired Anisette data from \(serverURL.absoluteString)")
                onSuccess?(serverURL)
                return result
            } catch {
                lastError = error
                debugLog("[Anisette Failover] Server [\(triedCount + 1)/\(servers.count)] '\(serverURL.absoluteString)' failed: \(error.localizedDescription)")
            }
        }

        debugLog("[Anisette Failover] All \(servers.count) servers failed. Last error: \(lastError?.localizedDescription ?? "unknown")")
        throw lastError ?? AnisetteError.allServersFailed
    }

    public func fetchServerList(from sourceURL: URL) async throws -> AnisetteServerData {
        var request = URLRequest(url: sourceURL)
        request.cachePolicy = .reloadIgnoringLocalCacheData

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResp = response as? HTTPURLResponse, httpResp.isSuccess else {
            let status = (response as? HTTPURLResponse)?.safeStatusCode ?? -1
            throw AnisetteError.serverListFetchFailed("Server returned HTTP \(status)")
        }

        let decoder = JSONDecoder()
        return try decoder.decode(AnisetteServerData.self, from: data)
    }

    public func fetchODAInfo(from serverSourceURL: URL, fallbackODAURL: URL? = nil) async throws -> ODAInfo {
        var request = URLRequest(url: serverSourceURL)
        request.cachePolicy = .reloadIgnoringLocalCacheData

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let httpResp = response as? HTTPURLResponse, httpResp.isSuccess else {
            let status = (response as? HTTPURLResponse)?.safeStatusCode ?? -1
            throw AnisetteError.downloadFailed("Server list request failed with HTTP \(status)")
        }

        let decoder = JSONDecoder()
        if let directInfo = try? decoder.decode(ODAInfo.self, from: data),
           directInfo.url != nil || directInfo.base64Payload != nil {
            return directInfo
        }

        let serverData = try? decoder.decode(AnisetteServerData.self, from: data)

        switch serverData?.oda {
        case .direct(let directInfo):
            return directInfo

        case .path(let pathString):
            let targetURL = (URL(string: pathString)?.scheme != nil ? URL(string: pathString) : URL(string: pathString, relativeTo: serverSourceURL)?.absoluteURL) ?? fallbackODAURL
            guard let url = targetURL else { throw AnisetteError.missingODAEntry }
            return try await fetchODAData(from: url)

        case .none:
            guard let fallbackURL = fallbackODAURL else {
                throw AnisetteError.missingODAEntry
            }
            return try await fetchODAData(from: fallbackURL)
        }
    }

    private func fetchODAData(from url: URL) async throws -> ODAInfo {
        var odaReq = URLRequest(url: url)
        odaReq.cachePolicy = .reloadIgnoringLocalCacheData
        let (odaData, odaResp) = try await URLSession.shared.data(for: odaReq)
        guard let httpOdaResp = odaResp as? HTTPURLResponse, httpOdaResp.isSuccess else {
            let status = (odaResp as? HTTPURLResponse)?.safeStatusCode ?? -1
            throw AnisetteError.downloadFailed("ODA metadata request failed with HTTP \(status)")
        }
        return try JSONDecoder().decode(ODAInfo.self, from: odaData)
    }

    public func downloadAndCacheLibs(
        from oda: ODAInfo,
        targetDirectory: URL? = nil,
        clientInfo: String = Constants.Anisette.defaultClientInfo
    ) async throws {
        guard !isCaching else {
            while isCaching {
                try await Task.sleep(nanoseconds: Constants.Anisette.cachingPollingDelayNanoseconds)
            }
            return
        }
        isCaching = true
        defer { isCaching = false }

        let libDir = targetDirectory ?? remoteLibsDir
        let fm = FileManager.default
        try fm.createDirectory(at: libDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: provisioningDir, withIntermediateDirectories: true)

        #if canImport(AnisetteToolkit)
        let source: AnisetteBinarySource
        if let urlStr = oda.url, let url = URL(string: urlStr), url.pathExtension.lowercased() == "ipsw" {
            source = .appleOfficialIPSW(url: url)
        } else {
            source = .appleOfficialIPSW()
        }
        _ = try await AnisetteBinaryManager.ensureBinaries(from: source, destinationDirectory: libDir)
        #else
        throw AnisetteError.providerNotReady("On-device CoreADI binary extraction is only supported on Apple platforms.")
        #endif
    }

    public func setupFromRemote(
        serverSourceURL: URL,
        fallbackODAURL: URL? = nil,
        force: Bool = false,
        clientInfo: String = Constants.Anisette.defaultClientInfo
    ) async throws {
        let targetLibDir = remoteLibsDir
        if !force && Self.validateLibrariesExist(at: targetLibDir) {
            debugLog("[AnisetteDataManager] CoreADI binaries already cached in \(targetLibDir.path).")
            return
        }
        #if canImport(AnisetteToolkit)
        let source: AnisetteBinarySource = serverSourceURL.pathExtension.lowercased() == "ipsw"
            ? .appleOfficialIPSW(url: serverSourceURL)
            : .appleOfficialIPSW()
        _ = try await AnisetteBinaryManager.ensureBinaries(
            from: source,
            destinationDirectory: targetLibDir,
            forceRedownload: force
        )
        #else
        throw AnisetteError.providerNotReady("On-device CoreADI binary extraction is only supported on Apple platforms.")
        #endif
    }

    private func computeSHA256HexUpper(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02X", $0) }.joined()
    }
}
